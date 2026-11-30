// CUSTOM: hostnames. Edit button + dialog for a host's display name.
// Display names can only be edited, never removed, so there is no reset/delete action.
// No _styles.scss: index.scss only globs components/, layouts/ and pages/.
import React, { useContext, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "react-query";

import Button from "components/buttons/Button";
import InputField from "components/forms/fields/InputField";
import Modal from "components/Modal";
import { notify } from "components/ToastNotification";
import { AppContext } from "context/app";
import useFormValidation, { IFormErrors } from "hooks/useFormValidation";
import { getErrorReason } from "interfaces/errors";

import customHostNamesAPI, { ICustomHostName } from "./customHostNamesAPI";

const baseClass = "custom-host-name-editor";
const MAX_LENGTH = 255;

interface IHostNameEditorModalProps {
  hostId: number;
  currentName: string;
  onExit: () => void;
}

interface IHostNameFormData {
  name: string;
}

const validate = ({ name }: IHostNameFormData): IFormErrors => {
  const errors: IFormErrors = {};
  const trimmed = name.trim();
  if (!trimmed) errors.name = "Enter a display name";
  else if (trimmed.length > MAX_LENGTH)
    errors.name = `Use ${MAX_LENGTH} characters or fewer`;
  return errors;
};

const HostNameEditorModal = ({
  hostId,
  currentName,
  onExit,
}: IHostNameEditorModalProps) => {
  const queryClient = useQueryClient();

  const {
    formData,
    setField,
    reset,
    getError,
    clearFieldError,
    validateField,
    handleSubmit,
    isSubmitting,
    isDirty,
  } = useFormValidation<IHostNameFormData>({
    initialFormData: { name: currentName },
    validate,
  });

  const { data, isLoading } = useQuery<ICustomHostName, Error>(
    ["custom-host-name", hostId],
    () => customHostNamesAPI.getHostName(hostId),
    {
      refetchOnWindowFocus: false,
      onSuccess: (resp) => {
        // Don't overwrite what the user already started typing.
        if (!isDirty) reset({ name: resp.display_name });
      },
    }
  );

  const { mutateAsync: saveName } = useMutation(
    (name: string) => customHostNamesAPI.setHostName(hostId, name),
    {
      onSuccess: () => {
        notify.success("Display name updated.");
        queryClient.invalidateQueries(["host", hostId]);
        queryClient.invalidateQueries(["custom-host-name", hostId]);
        onExit();
      },
      onError: (err) => {
        notify.error(
          getErrorReason(err) ||
            "Couldn't update the display name. Please try again.",
          { response: err }
        );
      },
    }
  );

  const onSave = ({ name }: IHostNameFormData) =>
    // Errors are toasted in onError; swallow them here so the hook only tracks in-flight state.
    saveName(name).catch(() => undefined);

  return (
    <Modal
      title="Edit display name"
      onExit={onExit}
      className={baseClass}
      isLoading={isLoading}
    >
      <form className={`${baseClass}__form`} onSubmit={handleSubmit(onSave)}>
        <InputField
          name="name"
          label="Display name"
          value={formData.name}
          autofocus
          error={getError("name")}
          onChange={(value: string) => setField("name", value)}
          onFocus={() => clearFieldError("name")}
          onBlur={() => validateField("name")}
          disabled={isSubmitting}
          inputOptions={{ maxLength: MAX_LENGTH }}
          helpText={
            data
              ? `Original name reported by the device: ${data.original_name}`
              : undefined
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

interface IHostNameEditorProps {
  /** The host details as shown in the host header (`summaryData`). */
  host: { id: number; display_name?: string };
  deviceUser?: boolean;
}

/** Renders nothing for users who can't edit hosts (observers, device users). */
const HostNameEditor = ({ host, deviceUser }: IHostNameEditorProps) => {
  const { isGlobalAdmin, isGlobalMaintainer } = useContext(AppContext);
  const [isOpen, setIsOpen] = useState(false);

  const hostId = host?.id;
  if (deviceUser || !hostId || !(isGlobalAdmin || isGlobalMaintainer)) {
    return null;
  }

  return (
    <>
      <span style={{ alignSelf: "center" }}>
        <Button
          variant="secondary"
          icon="pencil"
          ariaLabel="Edit display name"
          title="Edit display name"
          onClick={() => setIsOpen(true)}
        />
      </span>
      {isOpen && (
        <HostNameEditorModal
          hostId={hostId}
          currentName={host.display_name ?? ""}
          onExit={() => setIsOpen(false)}
        />
      )}
    </>
  );
};

export default HostNameEditor;
