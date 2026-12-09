// CUSTOM: appcatalog. The device's own "App catalog" page, opened from the tray icon
// (/device/<token>/apps): the apps IT offers to this device, each with an Install button,
// and "Request an app". Signed in by the device's token, like Fleet's "My device"; there
// is no Fleet user here, and the page shows nothing but this device's own list.

import React, { useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "react-query";

import Button from "components/buttons/Button";
import InputField from "components/forms/fields/InputField";
import Icon from "components/Icon";
import InfoBanner from "components/InfoBanner";
import Modal from "components/Modal";
import Spinner from "components/Spinner";
import { getErrorReason } from "interfaces/errors";

import customAppCatalogAPI, {
  ICustomAppRequestFormData,
  ICustomDeviceApp,
  ICustomDeviceAppsResponse,
} from "./customAppCatalogAPI";
import { formatSize } from "./helpers";

const baseClass = "custom-device-apps";

// As the server's limits (custom_app_installs.go).
const REQUEST_NAME_MAX_LENGTH = 100;
const REQUEST_REASON_MAX_LENGTH = 500;
const REQUEST_URL_MAX_LENGTH = 500;

const isWebAddress = (value: string) => {
  try {
    const u = new URL(value);
    return (u.protocol === "https:" || u.protocol === "http:") && !!u.hostname;
  } catch {
    return false;
  }
};

interface IRequestAppModalProps {
  token: string;
  onExit: () => void;
  onSent: () => void;
}

const RequestAppModal = ({ token, onExit, onSent }: IRequestAppModalProps) => {
  const [form, setForm] = useState<ICustomAppRequestFormData>({
    name: "",
    reason: "",
    url: "",
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [problem, setProblem] = useState("");

  const { mutate: send, isLoading } = useMutation(
    (request: ICustomAppRequestFormData) =>
      customAppCatalogAPI.deviceRequest(token, request),
    {
      onSuccess: onSent,
      onError: (err) =>
        setProblem(
          getErrorReason(err) ||
            "The request could not be sent. Please try again."
        ),
    }
  );

  const set = (field: keyof ICustomAppRequestFormData) => (value: string) =>
    setForm((prev) => ({ ...prev, [field]: value }));
  const clearError = (field: string) =>
    setErrors((prev) => {
      if (!prev[field]) return prev;
      const next = { ...prev };
      delete next[field];
      return next;
    });

  const onSubmit = (evt: React.FormEvent) => {
    evt.preventDefault();
    if (isLoading) return;
    const request = {
      name: form.name.trim(),
      reason: form.reason.trim(),
      url: form.url.trim(),
    };
    const found: Record<string, string> = {};
    if (!request.name) found.name = "Enter the app's name";
    if (!request.reason) found.reason = "Say what you need the app for";
    if (!request.url) found.url = "Enter the web address of the app";
    else if (!isWebAddress(request.url)) {
      found.url = "Enter a web address that starts with https://";
    }
    setErrors(found);
    setProblem("");
    if (Object.keys(found).length) return;
    send(request);
  };

  return (
    <Modal
      title="Request an app"
      onExit={onExit}
      className={`${baseClass}__request-modal`}
    >
      <form className={`${baseClass}__request-form`} onSubmit={onSubmit}>
        <p>
          Is an app you need for work not on the list? Tell IT which one and
          why. IT installs it for you or adds it to the catalog.
        </p>
        <InputField
          name="name"
          label="App"
          placeholder="Name of the app"
          value={form.name}
          error={errors.name}
          autofocus
          onChange={set("name")}
          onFocus={() => clearError("name")}
          disabled={isLoading}
          inputOptions={{ maxLength: REQUEST_NAME_MAX_LENGTH }}
        />
        <InputField
          name="url"
          label="Web address of the app"
          placeholder="https://"
          value={form.url}
          error={errors.url}
          onChange={set("url")}
          onFocus={() => clearError("url")}
          disabled={isLoading}
          inputOptions={{ maxLength: REQUEST_URL_MAX_LENGTH }}
          helpText="The vendor's page where it can be downloaded."
        />
        <InputField
          name="reason"
          type="textarea"
          label="Why you need it"
          value={form.reason}
          error={errors.reason}
          onChange={set("reason")}
          onFocus={() => clearError("reason")}
          disabled={isLoading}
          inputOptions={{ maxLength: REQUEST_REASON_MAX_LENGTH }}
        />
        {problem && (
          <p className={`${baseClass}__problem`} role="alert">
            {problem}
          </p>
        )}
        <div className="modal-cta-wrap">
          <Button type="submit" isLoading={isLoading} disabled={isLoading}>
            Send request
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isLoading}>
            Cancel
          </Button>
        </div>
      </form>
    </Modal>
  );
};

interface IAppRowProps {
  app: ICustomDeviceApp;
  canInstall: boolean;
  isAsking: boolean;
  onInstall: (app: ICustomDeviceApp) => void;
}

const AppRow = ({ app, canInstall, isAsking, onInstall }: IAppRowProps) => {
  const renderAction = () => {
    switch (app.status) {
      case "installing":
        return (
          <span className={`${baseClass}__state`} role="status">
            <Spinner size="x-small" centered={false} />
            Installing…
          </span>
        );
      case "installed":
        return (
          <span
            className={`${baseClass}__state`}
            aria-label={`${app.name}: installed`}
          >
            <Icon name="success" />
            Installed
          </span>
        );
      case "failed":
        return (
          <Button
            variant="secondary"
            onClick={() => onInstall(app)}
            disabled={!canInstall || isAsking}
            ariaLabel={`Failed, try again: ${app.name}`}
          >
            Failed – Try again
          </Button>
        );
      default:
        return (
          <Button
            onClick={() => onInstall(app)}
            disabled={!canInstall || isAsking}
            ariaLabel={`Install ${app.name}`}
          >
            Install
          </Button>
        );
    }
  };
  return (
    <li className={`${baseClass}__app`}>
      <div className={`${baseClass}__app-text`}>
        <span className={`${baseClass}__app-name`}>{app.name}</span>
        <span className={`${baseClass}__app-info`}>
          {[app.version, formatSize(app.size)].filter(Boolean).join(" · ")}
        </span>
        {app.status === "failed" && app.problem && (
          <span className={`${baseClass}__app-problem`}>{app.problem}</span>
        )}
      </div>
      <div className={`${baseClass}__app-action`}>{renderAction()}</div>
    </li>
  );
};

interface IDeviceAppsPageProps {
  params: { device_auth_token: string };
}

const DeviceAppsPage = ({
  params: { device_auth_token: token },
}: IDeviceAppsPageProps) => {
  const queryClient = useQueryClient();
  const queryKey = ["custom-device-apps", token];
  const [isRequesting, setIsRequesting] = useState(false);
  const [notice, setNotice] = useState("");
  const [problem, setProblem] = useState("");
  const [isStale, setIsStale] = useState(false);
  const refused = useRef(false);

  const { data, isLoading } = useQuery<ICustomDeviceAppsResponse, Error>(
    queryKey,
    () => customAppCatalogAPI.deviceApps(token),
    {
      retry: false,
      refetchOnWindowFocus: () => !refused.current,
      // Often while something is being installed, so that the button follows; seldom otherwise.
      refetchInterval: (latest) => {
        // Never ask again with a token Fleet refused: Fleet shuts an address out after
        // repeated failed device requests, and a whole office can share one address.
        if (refused.current) return false;
        return latest?.apps.some((a) => a.status === "installing")
          ? 5000
          : 60000;
      },
      onSuccess: () => setIsStale(false),
      onError: (err) => {
        const status = (err as { status?: number })?.status;
        if (status === 401 || status === 403) {
          refused.current = true;
          queryClient.setQueryData(queryKey, undefined);
        } else {
          setIsStale(true);
        }
      },
    }
  );

  const { mutate: install, isLoading: isAsking } = useMutation(
    (app: ICustomDeviceApp) => customAppCatalogAPI.deviceInstall(token, app.id),
    {
      onMutate: () => {
        setProblem("");
        setNotice("");
      },
      onError: (err) =>
        setProblem(
          getErrorReason(err) ||
            "The install could not be started. Please try again."
        ),
      onSettled: () => queryClient.invalidateQueries(queryKey),
    }
  );

  const renderBody = () => {
    if (isLoading) return <Spinner />;
    if (!data) {
      return (
        <InfoBanner color="yellow">
          This page could not be opened, or it has expired. Open{" "}
          <b>App catalog</b> again from the icon next to the clock.
        </InfoBanner>
      );
    }
    return (
      <>
        {data.cannot_install && (
          <InfoBanner color="yellow">{data.cannot_install}</InfoBanner>
        )}
        {isStale && (
          <p className={`${baseClass}__foot`} role="status">
            Fleet could not be reached just now. This page tries again by
            itself.
          </p>
        )}
        <div role="status">{notice && <InfoBanner>{notice}</InfoBanner>}</div>
        {problem && (
          <p className={`${baseClass}__problem`} role="alert">
            {problem}
          </p>
        )}
        {data.apps.length ? (
          <ul className={`${baseClass}__list`}>
            {data.apps.map((app) => (
              <AppRow
                key={app.id}
                app={app}
                canInstall={!data.cannot_install}
                isAsking={isAsking}
                onInstall={install}
              />
            ))}
          </ul>
        ) : (
          <p className={`${baseClass}__empty`}>
            There are no apps for this device yet.
          </p>
        )}
        {data.open_requests >= data.max_requests && (
          <p className={`${baseClass}__foot`}>
            You have {data.open_requests} requests waiting for IT. You can ask
            for another app once IT has answered one.
          </p>
        )}
        <p className={`${baseClass}__foot`}>
          Apps install in the background, without questions. You can keep
          working; a large app takes a few minutes.
        </p>
      </>
    );
  };

  return (
    <div className={baseClass}>
      <main className={`${baseClass}__content`}>
        <div className={`${baseClass}__header`}>
          <div>
            <h1>App catalog</h1>
            {data?.device_name && (
              <p className={`${baseClass}__device`}>{data.device_name}</p>
            )}
          </div>
          {data && (
            <Button
              variant="secondary"
              onClick={() => setIsRequesting(true)}
              disabled={data.open_requests >= data.max_requests}
            >
              Request an app
            </Button>
          )}
        </div>
        {renderBody()}
      </main>
      {isRequesting && (
        <RequestAppModal
          token={token}
          onExit={() => setIsRequesting(false)}
          onSent={() => {
            setIsRequesting(false);
            setProblem("");
            setNotice(
              "Your request was sent to IT. They will get back to you."
            );
            queryClient.invalidateQueries(queryKey);
          }}
        />
      )}
    </div>
  );
};

export default DeviceAppsPage;
