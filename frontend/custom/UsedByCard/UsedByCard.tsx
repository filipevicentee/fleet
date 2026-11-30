// CUSTOM: usedby. Replaces Fleet's User card (IdP fields are Premium-only) with a single
// "Used by" email, stored as Fleet's "custom" device mapping. Saving the field empty
// removes the email, the way Fleet's own user dialog removes its username.
// Reuses the upstream `user-card` classes for layout.
import classnames from "classnames";
import React, { useState } from "react";
import { useMutation, useQueryClient } from "react-query";

import Button from "components/buttons/Button";
import Card from "components/Card";
import CardHeader from "components/CardHeader";
import DataSet from "components/DataSet";
import InputField from "components/forms/fields/InputField";
import validEmail from "components/forms/validators/valid_email";
import Modal from "components/Modal";
import { notify } from "components/ToastNotification";
import useFormValidation, { IFormErrors } from "hooks/useFormValidation";
import { getErrorReason } from "interfaces/errors";
import { IHostEndUser } from "interfaces/host";
import { DEFAULT_EMPTY_CELL_VALUE } from "utilities/constants";

import customUsedByAPI from "./customUsedByAPI";

const baseClass = "user-card";
const EMAIL_MAX_LENGTH = 255; // host_emails.email is VARCHAR(255)

type ClickHandler = (
  e:
    | React.MouseEvent<HTMLButtonElement>
    | React.KeyboardEvent<HTMLButtonElement>
) => void;

/** The "Used by" email is the host's "custom" device mapping. */
export const getUsedByEmail = (endUsers: IHostEndUser[]): string =>
  endUsers[0]?.other_emails?.find((e) => e.source === "custom")?.email ?? "";

interface IUsedByFormData {
  email: string;
}

/** An empty field is only accepted when there is an email to remove. */
const validateFor = (canRemove: boolean) => ({
  email,
}: IUsedByFormData): IFormErrors => {
  const errors: IFormErrors = {};
  const trimmed = email.trim();
  if (!trimmed) {
    if (!canRemove) errors.email = "Enter an email";
  } else if (trimmed.length > EMAIL_MAX_LENGTH)
    errors.email = `Use ${EMAIL_MAX_LENGTH} characters or fewer`;
  else if (!validEmail(trimmed)) errors.email = "Enter a valid email";
  return errors;
};

interface IEditUsedByModalProps {
  hostId: number;
  currentEmail: string;
  onExit: () => void;
}

const EditUsedByModal = ({
  hostId,
  currentEmail,
  onExit,
}: IEditUsedByModalProps) => {
  const queryClient = useQueryClient();
  const {
    formData,
    setField,
    getError,
    clearFieldError,
    validateField,
    handleSubmit,
    isSubmitting,
  } = useFormValidation<IUsedByFormData>({
    initialFormData: { email: currentEmail },
    validate: validateFor(!!currentEmail),
  });

  const { mutateAsync: saveEmail } = useMutation(
    (email: string) =>
      email
        ? customUsedByAPI.setUsedBy(hostId, email)
        : customUsedByAPI.removeUsedBy(hostId),
    {
      onSuccess: (_data, email) => {
        notify.success(email ? "Used by updated." : "Used by removed.");
        queryClient.invalidateQueries(["host", hostId]);
        onExit();
      },
      onError: (err) => {
        notify.error(
          getErrorReason(err) || "Couldn't update Used by. Please try again.",
          { response: err }
        );
      },
    }
  );

  const onSave = ({ email }: IUsedByFormData) =>
    // Errors are toasted in onError; swallow them so the hook only tracks in-flight state.
    saveEmail(email.trim()).catch(() => undefined);

  return (
    <Modal
      title={currentEmail ? "Edit Used by" : "Add Used by"}
      onExit={onExit}
      className="custom-used-by-modal"
    >
      <form onSubmit={handleSubmit(onSave)}>
        <InputField
          name="email"
          label="Email"
          placeholder="name@indiecampers.com"
          value={formData.email}
          autofocus
          error={getError("email")}
          onChange={(value: string) => setField("email", value)}
          onFocus={() => clearFieldError("email")}
          onBlur={() => validateField("email")}
          disabled={isSubmitting}
          inputOptions={{ maxLength: EMAIL_MAX_LENGTH, type: "email" }}
          helpText={
            currentEmail
              ? "The person this device is handed out to. Leave empty to remove."
              : "The person this device is handed out to."
          }
        />
        <div className="modal-cta-wrap">
          <Button
            type="submit"
            isLoading={isSubmitting}
            disabled={isSubmitting}
          >
            Save
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isSubmitting}>
            Cancel
          </Button>
        </div>
      </form>
    </Modal>
  );
};

/** Accepts the same props as Fleet's User card, so it can replace it with an import swap. */
interface IUsedByCardProps {
  endUsers: IHostEndUser[];
  /** Required to edit; without it the card is read-only (e.g. My device page). */
  hostId?: number;
  canWriteEndUser?: boolean;
  canViewMyDeviceLink?: boolean;
  className?: string;
  /** Ignored: it opened Fleet's Premium-only end user modal. */
  // eslint-disable-next-line react/no-unused-prop-types
  onClickUpdateUser?: ClickHandler;
  onClickMyDevice?: ClickHandler;
}

const UsedByCard = ({
  endUsers,
  hostId,
  canWriteEndUser = false,
  canViewMyDeviceLink = false,
  className,
  onClickMyDevice,
}: IUsedByCardProps) => {
  const [isEditing, setIsEditing] = useState(false);
  const email = getUsedByEmail(endUsers);
  const canEdit = canWriteEndUser && !!hostId;

  return (
    <Card className={classnames(baseClass, className)} paddingSize="xlarge">
      <div className={`${baseClass}__header`}>
        <CardHeader header="User" />
        <div className={`${baseClass}__header-actions`}>
          {canViewMyDeviceLink && (
            <Button
              variant="secondary"
              onClick={onClickMyDevice}
              size="small"
              icon="external-link"
              iconPosition="right"
            >
              My device
            </Button>
          )}
          {canEdit && (
            <Button
              variant="secondary"
              onClick={() => setIsEditing(true)}
              size="small"
              icon={email ? "pencil" : "plus"}
            >
              {email ? "Edit user" : "Add user"}
            </Button>
          )}
        </div>
      </div>
      <DataSet title="Used by" value={email || DEFAULT_EMPTY_CELL_VALUE} />
      {isEditing && hostId && (
        <EditUsedByModal
          hostId={hostId}
          currentEmail={email}
          onExit={() => setIsEditing(false)}
        />
      )}
    </Card>
  );
};

export default UsedByCard;
