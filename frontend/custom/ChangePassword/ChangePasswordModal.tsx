// CUSTOM: passwords. The "Change password" dialog of a host (Actions dropdown). IT picks
// one of the device's local accounts and either types a password or leaves the field
// empty. Empty: the device gives the account a new, random password and sends it back
// encrypted; the dialog then shows it on request. It is fetched only when "Show password"
// or "Copy" is clicked (each fetch is recorded on the server), so what is blurred on
// screen is a stand-in, never the real password. Typed: the device sets exactly that;
// nothing is kept or shown afterwards. A tick box has the device sign the account out
// right after the change.
import classnames from "classnames";
import React, { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "react-query";

import Button from "components/buttons/Button";
import Checkbox from "components/forms/fields/Checkbox";
import DropdownWrapper from "components/forms/fields/DropdownWrapper";
import FormField from "components/forms/FormField";
import { HumanTimeDiffWithDateTip } from "components/HumanTimeDiffWithDateTip";
import InfoBanner from "components/InfoBanner";
import Modal from "components/Modal";
import Spinner from "components/Spinner";
import { notify } from "components/ToastNotification";
import { getErrorReason } from "interfaces/errors";
import { stringToClipboard } from "utilities/copy_text";
import { internationalTimeFormat } from "utilities/helpers";

import customPasswordAPI, {
  ICustomPasswordChange,
  ICustomPasswordOverview,
} from "./customPasswordAPI";

const baseClass = "custom-change-password";
// The shape of a generated password, so that the blurred text has the right width.
const PLACEHOLDER = "xxxx-xxxx-xxxx";
/** A shown password is hidden again after this long. */
export const AUTO_HIDE_MS = 60 * 1000;
/** While the device has not answered, the dialog looks again this often. */
export const PENDING_REFRESH_MS = 5 * 1000;
/** What Windows takes for a local account. */
const PASSWORD_MAX_LENGTH = 127;

/** What is wrong with a typed password, before it is sent ("" if nothing). */
export const typedPasswordProblem = (password: string) => {
  if (password !== password.trim()) {
    return "Remove the space at the beginning or end";
  }
  if (password.length > PASSWORD_MAX_LENGTH) {
    return `Enter at most ${PASSWORD_MAX_LENGTH} characters`;
  }
  return "";
};

/** What became of signing the account out, when it plainly worked or was not needed. */
const signOutSentence = (change: ICustomPasswordChange) => {
  if (change.sign_out_result === "done") {
    return " The account was signed out of the device.";
  }
  if (change.sign_out_result === "not_signed_in") {
    return " The account was not signed in on the device, so there was nothing to sign out.";
  }
  return "";
};

const formatDate = (value?: string) => {
  const date = value ? new Date(value) : undefined;
  return date && !Number.isNaN(date.getTime())
    ? internationalTimeFormat(date)
    : "---";
};

interface ITypedPasswordFieldProps {
  value: string;
  onChange: (value: string) => void;
  error?: string;
  disabled?: boolean;
}

const TYPED_FIELD = "custom-change-password-typed";

/**
 * The field for a typed password. It looks like Fleet's own input with its "show" button
 * (same wrapper, same classes), but it is deliberately not a browser password field:
 * what is typed here is the password of an account on a device, and the browser must not
 * offer to save it, fill it in or suggest one. The dots are drawn by a style.
 */
const TypedPasswordField = ({
  value,
  onChange,
  error,
  disabled,
}: ITypedPasswordFieldProps) => {
  const [isShown, setIsShown] = useState(false);
  return (
    <FormField
      name={TYPED_FIELD}
      label="Password"
      type="input"
      error={error}
      helpText="Optional. The device sets exactly what you type, and Fleet does not keep it. Do not use the same password on several devices."
    >
      <div className="input-field__input-container input-field__input-container--has-actions">
        <input
          id={TYPED_FIELD}
          name={TYPED_FIELD}
          type="text"
          className={classnames("input-field", {
            [`${baseClass}__masked`]: !isShown,
            "input-field--error": !!error,
            "input-field--disabled": disabled,
          })}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder="Leave empty for a random password"
          disabled={disabled}
          maxLength={PASSWORD_MAX_LENGTH + 1}
          autoComplete="off"
          autoCorrect="off"
          autoCapitalize="off"
          spellCheck={false}
          data-1p-ignore
          data-lpignore="true"
          data-bwignore
          data-form-type="other"
        />
        <div className="input-field__action-buttons">
          <Button
            variant="secondary"
            className="input-field__action-button"
            onClick={() => setIsShown(!isShown)}
            ariaLabel={isShown ? "Hide what I typed" : "Show what I typed"}
            ariaPressed={isShown}
            icon="eye"
          />
        </div>
      </div>
    </FormField>
  );
};

interface IChangePasswordModalProps {
  /** The host as shown in the host header. */
  host: { id: number; display_name?: string; status?: string };
  onExit: () => void;
}

interface IResultProps {
  hostId: number;
  hostName: string;
  isOffline: boolean;
  change: ICustomPasswordChange;
  onAnother: () => void;
  onExit: () => void;
  onShown: () => void;
}

/** One request: waiting for the device, the new password, or why it did not work. */
const Result = ({
  hostId,
  hostName,
  isOffline,
  change,
  onAnother,
  onExit,
  onShown,
}: IResultProps) => {
  const [shown, setShown] = useState<string | null>(null);
  const [isFetching, setIsFetching] = useState(false);
  // The request this view is showing now, for an answer that arrives after it changed
  // (or after the window was closed: null).
  const current = useRef<number | null>(change.id);
  current.current = change.id;
  useEffect(
    () => () => {
      current.current = null;
    },
    []
  );

  // Never leave a password on screen, or in memory, longer than needed.
  useEffect(() => {
    if (!shown) return undefined;
    const timer = setTimeout(() => setShown(null), AUTO_HIDE_MS);
    return () => clearTimeout(timer);
  }, [shown]);
  useEffect(() => setShown(null), [change.id, change.status]);

  const fetchPassword = async (): Promise<string | null> => {
    if (shown) return shown;
    setIsFetching(true);
    try {
      const resp = await customPasswordAPI.reveal(hostId, change.id);
      onShown();
      return current.current === change.id ? resp.password : null;
    } catch (err) {
      notify.error(
        getErrorReason(err) || "Couldn't get the password. Please try again.",
        { response: err }
      );
      return null;
    } finally {
      if (current.current !== null) setIsFetching(false);
    }
  };

  const onShow = async () => {
    if (shown) {
      setShown(null);
      return;
    }
    const password = await fetchPassword();
    if (password) setShown(password);
  };

  const onCopy = async () => {
    const password = await fetchPassword();
    if (!password) return;
    try {
      await stringToClipboard(password);
      notify.success(
        "Password copied. It stays in your clipboard until you copy something else."
      );
    } catch {
      notify.error("Couldn't copy the password. Show it and copy it by hand.");
    }
  };

  const account = <b>{change.username}</b>;

  if (change.status === "pending") {
    return (
      <div className={`${baseClass}__result`}>
        <div className={`${baseClass}__waiting`} role="status">
          <Spinner size="x-small" centered={false} delay={0} />
          <span>
            Waiting for <b>{hostName}</b> to change the password of {account}
            {change.sign_out ? " and sign the account out" : ""}...
          </span>
        </div>
        <p className={`${baseClass}__help`}>
          {isOffline
            ? "This device is offline. The password changes the next time it connects to Fleet, which can be much later."
            : "This usually takes less than a minute."}{" "}
          {change.typed
            ? "You can close this window: the password you typed is set all the same. If the device has not come for it within a day, the request is withdrawn."
            : "You can close this window: open Change password again to read the new password."}
        </p>
        <div className="modal-cta-wrap">
          <Button onClick={onExit}>Close</Button>
        </div>
      </div>
    );
  }

  if (change.status === "ready") {
    return (
      <div className={`${baseClass}__result`}>
        <p>
          The password of {account} was changed{" "}
          <HumanTimeDiffWithDateTip timeString={change.changed_at ?? ""} />.{" "}
          {change.force_change
            ? "Windows asks for a new password at the next sign-in."
            : "It stays the account's password until someone changes it."}
          {signOutSentence(change)}
        </p>
        {change.note && <InfoBanner color="yellow">{change.note}</InfoBanner>}
        <div className={`${baseClass}__password`}>
          {shown ? (
            <span
              data-testid="new-password"
              className={`${baseClass}__value`}
              style={{ userSelect: "all" }}
            >
              {shown}
            </span>
          ) : (
            <>
              {/* A stand-in to blur, not the password: not for screen readers. */}
              <span
                data-testid="new-password"
                aria-hidden="true"
                className={`${baseClass}__value`}
                style={{ filter: "blur(5px)", userSelect: "none" }}
              >
                {PLACEHOLDER}
              </span>
              <span className="sr-only">The new password is hidden</span>
            </>
          )}
          <Button
            variant="secondary"
            size="small"
            onClick={onShow}
            disabled={isFetching}
          >
            {shown ? "Hide password" : "Show password"}
          </Button>
          <Button
            variant="secondary"
            size="small"
            onClick={onCopy}
            disabled={isFetching}
          >
            Copy
          </Button>
        </div>
        <p className={`${baseClass}__help`}>
          It can be read here until {formatDate(change.readable_until)}.{" "}
          {change.views > 0
            ? `Shown ${change.views} ${
                change.views === 1 ? "time" : "times"
              }, last by ${change.last_viewed_by || "someone"}.`
            : "Not shown to anyone yet."}
        </p>
        <div className="modal-cta-wrap">
          <Button onClick={onExit}>Done</Button>
          <Button variant="secondary" onClick={onAnother}>
            Change another password
          </Button>
        </div>
      </div>
    );
  }

  if (change.status === "done") {
    return (
      <div className={`${baseClass}__result`}>
        <p>
          The password of {account} was set to what you typed,{" "}
          <HumanTimeDiffWithDateTip timeString={change.changed_at ?? ""} />.{" "}
          {change.force_change
            ? "Windows asks for a new password at the next sign-in."
            : "It stays the account's password until someone changes it."}
          {signOutSentence(change)}
        </p>
        {change.note && <InfoBanner color="yellow">{change.note}</InfoBanner>}
        <p className={`${baseClass}__help`}>
          A typed password is not kept in Fleet.
        </p>
        <div className="modal-cta-wrap">
          <Button onClick={onExit}>Done</Button>
          <Button variant="secondary" onClick={onAnother}>
            Change another password
          </Button>
        </div>
      </div>
    );
  }

  // failed, canceled (expired never gets here: the form is shown instead)
  return (
    <div className={`${baseClass}__result`}>
      <InfoBanner color="yellow">
        The password of {account} was not changed.{" "}
        {change.detail || "The device did not say why."}
      </InfoBanner>
      <div className="modal-cta-wrap">
        <Button onClick={onAnother}>Try again</Button>
        <Button variant="secondary" onClick={onExit}>
          Close
        </Button>
      </div>
    </div>
  );
};

const ChangePasswordModal = ({ host, onExit }: IChangePasswordModalProps) => {
  const queryClient = useQueryClient();
  const hostId = host.id;
  const hostName = host.display_name || "This device";
  const isOffline = host.status !== "online";
  const queryKey = ["custom-password", hostId];

  const { data, isLoading, error } = useQuery<ICustomPasswordOverview, Error>(
    queryKey,
    () => customPasswordAPI.status(hostId),
    {
      refetchOnWindowFocus: false,
      retry: false,
      refetchInterval: (d) =>
        d?.latest?.status === "pending" ? PENDING_REFRESH_MS : false,
    }
  );

  const [username, setUsername] = useState("");
  const [forceChange, setForceChange] = useState(true);
  const [accountError, setAccountError] = useState("");
  // What IT typed; empty means "the device makes one". Dropped as soon as it was sent.
  const [typed, setTyped] = useState("");
  const [passwordError, setPasswordError] = useState("");
  // Signing someone out closes what they have open: never on unless ticked for this change.
  const [signOut, setSignOut] = useState(false);
  // null: not decided by the user yet. Then a request that is on its way, or whose
  // password can be read, is shown; anything else opens the form.
  const [formWanted, setFormWanted] = useState<boolean | null>(null);

  const { mutate: change, isLoading: isChanging } = useMutation(
    (account: string) =>
      customPasswordAPI.change(hostId, account, forceChange, typed, signOut),
    {
      onSuccess: async (resp) => {
        setTyped("");
        setSignOut(false);
        // An answer to an earlier question that is still on its way must not land on
        // top of this one: it would show the request before this one again.
        await queryClient.cancelQueries(queryKey);
        queryClient.setQueryData(queryKey, resp);
        setFormWanted(false);
      },
      onError: (err) => {
        notify.error(
          getErrorReason(err) ||
            "Couldn't request the password change. Please try again.",
          { response: err }
        );
        queryClient.invalidateQueries(queryKey);
      },
    }
  );

  const latest = data?.latest ?? null;
  const accounts = data?.accounts ?? [];
  // A device with one account: no need to make IT pick it.
  const onlyAccount = accounts.length === 1 ? accounts[0] : "";
  const chosen = accounts.includes(username) ? username : onlyAccount;

  const showForm =
    formWanted ??
    !(latest && (latest.status === "pending" || latest.status === "ready"));

  const onSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const problem = typedPasswordProblem(typed);
    if (!chosen) setAccountError("Choose an account");
    if (problem) setPasswordError(problem);
    if (!chosen || problem) return;
    change(chosen);
  };

  const renderForm = (overview: ICustomPasswordOverview) => {
    if (!overview.supported) {
      return (
        <>
          <p>
            Changing a password from Fleet is only available for Windows devices
            for now.
          </p>
          <div className="modal-cta-wrap">
            <Button onClick={onExit}>Close</Button>
          </div>
        </>
      );
    }
    const canSubmit = overview.configured && accounts.length > 0;
    return (
      <form className={`${baseClass}__form`} onSubmit={onSubmit}>
        {!overview.configured && (
          <InfoBanner color="yellow">
            This Fleet server has no escrow key, so it cannot keep a new
            password safe. Passwords cannot be changed from here until it has
            one.
          </InfoBanner>
        )}
        {latest &&
          (latest.status === "failed" || latest.status === "canceled") && (
            <InfoBanner color="yellow">
              The last change asked for here (account {latest.username}) did not
              happen. {latest.detail}
            </InfoBanner>
          )}
        <p>
          Type a password for the account, or leave the field empty and{" "}
          <b>{hostName}</b> makes a random one, which you can read here for{" "}
          {overview.keep_hours} hours.
        </p>
        {accounts.length === 0 ? (
          <p>
            This device has not reported any local account yet. Refetch it and
            open this window again.
          </p>
        ) : (
          <DropdownWrapper
            name="custom-change-password-account"
            label="Account"
            ariaLabel="Account"
            placeholder="Choose an account"
            value={chosen}
            options={accounts.map((a) => ({ label: a, value: a }))}
            onChange={(option) => {
              setAccountError("");
              setUsername(option?.value ?? "");
            }}
            error={accountError || undefined}
            isDisabled={isChanging}
            helpText="The device's local accounts. A new account shows up after a refetch."
          />
        )}
        {accounts.length > 0 && (
          <TypedPasswordField
            value={typed}
            onChange={(value) => {
              setPasswordError("");
              setTyped(value);
            }}
            error={passwordError || undefined}
            disabled={isChanging}
          />
        )}
        <Checkbox
          name="custom-change-password-force"
          ariaLabel="Ask for a new password at the next sign-in"
          value={forceChange}
          onChange={() => setForceChange(!forceChange)}
          disabled={isChanging}
          helpText="The user signs in with the password you give them and must choose their own at once. For that, the account's “Password never expires” setting is switched off if it is on. Without this tick, the password you give them stays the account's password."
        >
          Ask for a new password at the next sign-in
        </Checkbox>
        <Checkbox
          name="custom-change-password-sign-out"
          ariaLabel="Sign the account out right after the change"
          value={signOut}
          onChange={() => setSignOut(!signOut)}
          disabled={isChanging}
          helpText="If the account is signed in on the device, Windows signs it out as soon as the password is set, so the new password is needed at once. Anything open and not saved in that session is lost."
        >
          Sign the account out right after the change
        </Checkbox>
        <p className={`${baseClass}__help`}>
          Windows protects some of the user&apos;s data with the old password:
          passwords saved in Windows or in a browser on this device, and files
          encrypted with EFS, can be lost when the password is changed this way.
        </p>
        {isOffline && (
          <p className={`${baseClass}__help`}>
            This device is offline. The password changes the next time it
            connects to Fleet, which can be much later.
          </p>
        )}
        <div className="modal-cta-wrap">
          <Button
            type="submit"
            isLoading={isChanging}
            disabled={isChanging || !canSubmit}
          >
            Change password
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isChanging}>
            Cancel
          </Button>
        </div>
      </form>
    );
  };

  const renderBody = () => {
    if (isLoading) return <Spinner />;
    // Only when there is nothing to show: a refresh that fails later (the window asks
    // again every few seconds while it waits) must not take away what is on screen.
    if (!data) {
      return (
        <>
          <InfoBanner color="yellow">
            {getErrorReason(error) ||
              "Couldn't load this device's accounts. Close this window and try again."}
          </InfoBanner>
          <div className="modal-cta-wrap">
            <Button onClick={onExit}>Close</Button>
          </div>
        </>
      );
    }
    // A password that is no longer kept is nothing to show: back to the form.
    if (showForm || !latest || latest.status === "expired") {
      return renderForm(data);
    }
    return (
      <Result
        hostId={hostId}
        hostName={hostName}
        isOffline={isOffline}
        change={latest}
        onAnother={() => {
          setUsername("");
          setTyped("");
          setPasswordError("");
          setSignOut(false);
          setFormWanted(true);
        }}
        onExit={onExit}
        onShown={() => queryClient.invalidateQueries(queryKey)}
      />
    );
  };

  return (
    <Modal title="Change password" onExit={onExit} className={baseClass}>
      {renderBody()}
    </Modal>
  );
};

export default ChangePasswordModal;
