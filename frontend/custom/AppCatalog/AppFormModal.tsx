// CUSTOM: appcatalog. One dialog for the three things done to an app of the catalog:
// add it (download link and/or file, + settings), edit its settings and link, or give it
// a file (a first one, or a newer one in the old one's place).

import React, { useState } from "react";

import Button from "components/buttons/Button";
import FileUploader from "components/FileUploader";
import Checkbox from "components/forms/fields/Checkbox";
import InputField from "components/forms/fields/InputField";
import Modal from "components/Modal";
import { notify } from "components/ToastNotification";
import { getErrorReason } from "interfaces/errors";

import customAppCatalogAPI, {
  ICustomApp,
  ICustomAppGroup,
  ICustomAppSettingsFormData,
} from "./customAppCatalogAPI";
import { formatSize, kindOfFile } from "./helpers";

const baseClass = "custom-app-form";

// As the server's columns (custom_apps).
const NAME_MAX_LENGTH = 100;
const VERSION_MAX_LENGTH = 50;
const ARGS_MAX_LENGTH = 500;
const URL_MAX_LENGTH = 1000;

/** The kind of installer a link's address ends in, if it says. */
const kindOfLink = (link: string) => {
  try {
    return kindOfFile(new URL(link.trim()).pathname);
  } catch {
    return "";
  }
};

export type AppFormMode = "add" | "edit" | "replace";

const TITLES: Record<AppFormMode, string> = {
  add: "Add app",
  edit: "Edit app",
  replace: "Replace file",
};

interface IAppFormModalProps {
  mode: AppFormMode;
  app?: ICustomApp;
  groups: ICustomAppGroup[];
  maxSize: number;
  /** False while the server has no folder for files: only links can be saved. */
  filesReady?: boolean;
  onExit: () => void;
  onSaved: () => void;
}

const AppFormModal = ({
  mode,
  app,
  groups,
  maxSize,
  filesReady = true,
  onExit,
  onSaved,
}: IAppFormModalProps) => {
  const withFile = mode !== "edit" && filesReady;
  const withSettings = mode !== "replace";
  const withLink = mode !== "replace";
  const [file, setFile] = useState<File | null>(null);
  const [link, setLink] = useState(app?.url ?? "");
  const [name, setName] = useState(app?.name ?? "");
  const [version, setVersion] = useState(
    mode === "edit" ? app?.version ?? "" : ""
  );
  const [installArgs, setInstallArgs] = useState(app?.install_args ?? "");
  const [allGroups, setAllGroups] = useState(app?.all_groups ?? true);
  const [groupIds, setGroupIds] = useState<number[]>(app?.group_ids ?? []);
  const [allowUnsigned, setAllowUnsigned] = useState(false);
  const [removeOld, setRemoveOld] = useState(app?.remove_old ?? false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [progress, setProgress] = useState<number | null>(null);
  const [isSaving, setIsSaving] = useState(false);

  // What kind of installer the settings are for: the chosen file's, else the app's.
  const kind =
    (file && kindOfFile(file.name)) || app?.kind || kindOfLink(link) || "";
  // A .pkg and an .msix take no install options.
  const takesOptions = kind !== "pkg" && kind !== "msix";
  const linkChanged = withLink && link.trim() !== (app?.url ?? "");

  const clearError = (field: string) =>
    setErrors((prev) => {
      if (!prev[field]) return prev;
      const next = { ...prev };
      delete next[field];
      return next;
    });

  // Said when the file is chosen: the uploader shows no error beside a chosen file.
  const fileProblem = (chosen: File) => {
    if (!kindOfFile(chosen.name))
      return "Choose a .msi, .exe, .msix or .pkg file";
    if (chosen.size > maxSize) {
      return `Choose a file of ${formatSize(maxSize)} or less`;
    }
    return "";
  };

  const validate = () => {
    const found: Record<string, string> = {};
    const typed = link.trim();
    if (mode === "replace" && !file) found.file = "Choose an installer file";
    if (mode === "add" && !file && !typed) {
      found.url = "Enter a download link, or choose a file below";
    } else if (withLink && typed && !/^https:\/\/[^\s/]+/i.test(typed)) {
      found.url = "Enter a link that starts with https://";
    } else if (mode === "edit" && !typed && !app?.has_file) {
      found.url = "Enter a download link (this app has no file)";
    }
    if (mode === "edit" && !name.trim()) found.name = "Enter the app's name";
    if (kind === "exe" && !installArgs.trim()) {
      found.install_args = "Enter the options that make it install silently";
    }
    if (withSettings && !allGroups && groupIds.length === 0) {
      found.groups = "Tick at least one group";
    }
    return found;
  };

  const onSubmit = async (evt: React.FormEvent) => {
    evt.preventDefault();
    if (isSaving) return;
    const found = validate();
    setErrors(found);
    if (Object.keys(found).length) return;

    const settings: ICustomAppSettingsFormData = {};
    if (withSettings) {
      settings.name = name.trim();
      settings.all_groups = allGroups;
      settings.group_ids = allGroups ? [] : groupIds;
    }
    if (version.trim() || mode === "edit") settings.version = version.trim();
    settings.install_args = takesOptions ? installArgs.trim() : "";
    if (withSettings && kind === "msix") settings.remove_old = removeOld;
    if (file) settings.allow_unsigned = allowUnsigned;
    if (mode === "add" && link.trim()) settings.url = link.trim();
    if (mode === "edit" && linkChanged) settings.url = link.trim();

    setIsSaving(true);
    try {
      const onProgress = (e: { loaded: number; total?: number }) =>
        setProgress(e.total ? Math.round((e.loaded / e.total) * 100) : null);
      if (mode === "add" && file) {
        await customAppCatalogAPI.add(file, settings, onProgress);
        notify.success("App added to the catalog.");
      } else if (mode === "add") {
        await customAppCatalogAPI.addLink(settings);
        notify.success("App added to the catalog.");
      } else if (mode === "replace" && app && file) {
        await customAppCatalogAPI.replaceFile(
          app.id,
          file,
          settings,
          onProgress
        );
        notify.success(app.has_file ? "File replaced." : "File added.");
      } else if (app) {
        await customAppCatalogAPI.edit(app.id, settings);
        notify.success("App updated.");
      }
      onSaved();
    } catch (err) {
      notify.error(
        getErrorReason(err) || "Couldn't save the app. Please try again.",
        { response: err }
      );
    } finally {
      setIsSaving(false);
      setProgress(null);
    }
  };

  const toggleGroup = (id: number) => {
    clearError("groups");
    setGroupIds((prev) =>
      prev.includes(id) ? prev.filter((g) => g !== id) : [...prev, id]
    );
  };

  const isNewFile = mode === "replace" && !app?.has_file;
  let saveLabel = "Save";
  if (mode === "add") saveLabel = "Add app";
  if (mode === "replace") saveLabel = isNewFile ? "Add file" : "Replace file";
  // The server downloads a new link once before it saves it.
  const checksLink = linkChanged && !!link.trim();
  let title = TITLES[mode];
  if (isNewFile) title = "Add file";

  return (
    <Modal
      title={title}
      onExit={onExit}
      className={baseClass}
      isContentDisabled={isSaving}
    >
      <form className={`${baseClass}__form`} onSubmit={onSubmit}>
        {isNewFile && app && (
          <p className={`${baseClass}__intro`}>
            <b>{app.name}</b> is installed from its download link. A file kept
            here is what devices install when the link does not work. It must be
            the same kind of installer (.{app.kind}).
          </p>
        )}
        {withLink && (
          <InputField
            name="url"
            label="Download link"
            placeholder="https://"
            value={link}
            error={errors.url}
            onChange={(value: string) => setLink(value)}
            onFocus={() => clearError("url")}
            disabled={isSaving}
            inputOptions={{ maxLength: URL_MAX_LENGTH }}
            helpText="The vendor's direct link to the installer (.msi, .exe, .msix or .pkg), best one that always gives the current version. Devices download from it first. The installer must be signed by its vendor: Fleet notes who signed it now, and devices install only what the same vendor signed."
          />
        )}
        {mode === "add" && !filesReady && (
          <p className={`${baseClass}__note`}>
            Files cannot be uploaded until the Fleet server has a folder for
            them. An app can be added with a download link alone.
          </p>
        )}
        {mode === "replace" && !isNewFile && app && (
          <p className={`${baseClass}__intro`}>
            The new file takes the place of <b>{app.file_name}</b> for{" "}
            <b>{app.name}</b>. Its name and groups stay as they are. Devices
            that have the app keep what they have; the new file is what is
            installed from now on.
          </p>
        )}
        {withFile && (
          <FileUploader
            graphicName="file-pkg"
            accept=".msi,.exe,.msix,.pkg"
            message={
              mode === "add"
                ? "Fallback file, used when the link does not work or there is none: .msi, .exe or .msix (Windows), .pkg (Mac)"
                : ".msi, .exe or .msix (Windows), .pkg (Mac)"
            }
            buttonMessage="Choose file"
            buttonType="secondary"
            disabled={isSaving}
            internalError={errors.file}
            onFileUpload={(files) => {
              const chosen = files?.[0] ?? null;
              const problem = chosen ? fileProblem(chosen) : "";
              setErrors((prev) => ({ ...prev, file: problem }));
              // A file that cannot be taken leaves the one chosen before in place.
              if (problem || !chosen) return;
              // Another kind of installer: the old file's options do not fit it.
              if (mode === "replace" && kindOfFile(chosen.name) !== kind) {
                setInstallArgs("");
              }
              setFile(chosen);
            }}
            fileDetails={
              file
                ? { name: file.name, description: formatSize(file.size) }
                : undefined
            }
            onDeleteFile={isSaving ? undefined : () => setFile(null)}
          />
        )}
        {withSettings && (
          <InputField
            name="name"
            label="Name"
            value={name}
            error={errors.name}
            onChange={(value: string) => setName(value)}
            onFocus={() => clearError("name")}
            disabled={isSaving}
            inputOptions={{ maxLength: NAME_MAX_LENGTH }}
            helpText={
              mode === "add"
                ? "What people see in the catalog. Leave empty to use the name the installer gives itself."
                : "What people see in the catalog."
            }
          />
        )}
        <InputField
          name="version"
          label="Version"
          value={version}
          onChange={(value: string) => setVersion(value)}
          disabled={isSaving}
          inputOptions={{ maxLength: VERSION_MAX_LENGTH }}
          helpText={
            mode === "edit"
              ? undefined
              : "Leave empty to use the version the installer gives itself."
          }
        />
        {takesOptions && (
          <InputField
            name="install_args"
            label="Silent install options"
            placeholder={kind === "exe" ? "/S" : ""}
            value={installArgs}
            error={errors.install_args}
            onChange={(value: string) => setInstallArgs(value)}
            onFocus={() => clearError("install_args")}
            disabled={isSaving}
            inputOptions={{ maxLength: ARGS_MAX_LENGTH }}
            helpText={
              kind === "exe"
                ? "An .exe needs the vendor's options for installing without any window or question, for example /S, /silent or /quiet /norestart."
                : "An .msi is always installed with /qn /norestart. Add more only if the vendor asks for it; an .exe needs its own options here. An .msix takes none."
            }
          />
        )}
        {kind === "msix" && (
          <p className={`${baseClass}__note`}>
            An .msix is installed for every user of the device and takes no
            install options. A device that already has the same or a newer
            version for every user is left as it is.
          </p>
        )}
        {withSettings && kind === "msix" && (
          <Checkbox
            name="remove_old"
            ariaLabel="Remove the older version too"
            value={removeOld}
            disabled={isSaving}
            onChange={() => setRemoveOld(!removeOld)}
            helpText="Once the new version is installed, older versions of this same package are taken off the device, for every user. People lose the settings and sign-in they had in the old version. Without the tick Windows moves each person to the new version by itself."
          >
            Remove the older version too
          </Checkbox>
        )}
        {withSettings && (
          <div className={`${baseClass}__groups`}>
            <div
              className={`form-field__label ${
                errors.groups ? "form-field__label--error" : ""
              }`}
            >
              {errors.groups || "Offered to"}
            </div>
            <Checkbox
              name="all_groups"
              ariaLabel="All groups, and devices in no group"
              value={allGroups}
              disabled={isSaving}
              onChange={() => {
                clearError("groups");
                setAllGroups(!allGroups);
              }}
            >
              All groups, and devices in no group
            </Checkbox>
            {!allGroups &&
              (groups.length ? (
                <div className={`${baseClass}__group-list`}>
                  {groups.map((g) => (
                    <Checkbox
                      key={g.id}
                      name={`group-${g.id}`}
                      ariaLabel={g.name}
                      value={groupIds.includes(g.id)}
                      disabled={isSaving}
                      onChange={() => toggleGroup(g.id)}
                    >
                      {g.name}
                    </Checkbox>
                  ))}
                </div>
              ) : (
                <p className={`${baseClass}__note`}>
                  There are no groups yet. Add one on the Groups page first.
                </p>
              ))}
          </div>
        )}
        {withFile && (mode === "replace" || !!file) && (
          <Checkbox
            name="allow_unsigned"
            ariaLabel="Allow a file without a vendor signature"
            value={allowUnsigned}
            disabled={isSaving}
            onChange={() => setAllowUnsigned(!allowUnsigned)}
            helpText="Devices check that a file is signed by its vendor before installing it. Tick this only for a file you trust that has no signature (an in-house tool); it is then installed after the SHA-256 check alone. This is for the file only: what a link gives must always be signed."
          >
            Allow a file without a vendor signature
          </Checkbox>
        )}
        <div className="modal-cta-wrap">
          <Button type="submit" isLoading={isSaving} disabled={isSaving}>
            {saveLabel}
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isSaving}>
            Cancel
          </Button>
        </div>
        {isSaving && !!file && (
          <p className={`${baseClass}__note`} role="status">
            {progress !== null && progress < 100
              ? `Uploading… ${progress}%`
              : "Checking the file…"}
          </p>
        )}
        {isSaving && !file && checksLink && (
          <p className={`${baseClass}__note`} role="status">
            Checking the link… The Fleet server downloads the installer once to
            see who signed it; a large one takes a few minutes.
          </p>
        )}
      </form>
    </Modal>
  );
};

export default AppFormModal;
