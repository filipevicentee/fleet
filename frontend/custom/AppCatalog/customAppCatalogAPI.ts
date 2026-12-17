// CUSTOM: appcatalog. Client for the App catalog's endpoints: the admin page's, and the
// ones a device reaches with its own token (its "App catalog" page).
import { AxiosProgressEvent } from "axios";

import sendRequest, { sendRequestWithProgress } from "services";

export type CustomAppPlatform = "windows" | "darwin";
export type CustomAppKind = "msi" | "exe" | "msix" | "pkg";

export interface ICustomApp {
  id: number;
  name: string;
  platform: CustomAppPlatform;
  kind: CustomAppKind;
  version: string;
  file_name: string;
  size: number;
  sha256: string;
  install_args: string;
  /** Who signed the file; "" for a file that was taken without a signature. */
  signer: string;
  all_groups: boolean;
  group_ids: number[];
  uploaded_by: string;
  uploaded_at: string;
  /** The vendor's download link devices try first; "" for an app with a file only. */
  url: string;
  /** Who signed what the link gave when it was checked. */
  url_signer: string;
  link_checked_at?: string;
  /** Why the link last failed on a device, if it did since it was checked. */
  link_problem?: string;
  link_problem_at?: string;
  /** Whether an installer file is kept on the Fleet server (the fallback). */
  has_file: boolean;
  /** .msix only: older versions are taken off the device before the install. */
  remove_old: boolean;
}

export interface ICustomAppGroup {
  id: number;
  name: string;
}

export interface ICustomAppsResponse {
  apps: ICustomApp[];
  groups: ICustomAppGroup[];
  /** False while the server has no folder for the files. */
  ready: boolean;
  /** The server setting that names the folder. */
  setting: string;
  max_size: number;
}

/** What IT sets on an app besides its file. */
export interface ICustomAppSettingsFormData {
  name?: string;
  version?: string;
  install_args?: string;
  all_groups?: boolean;
  group_ids?: number[];
  allow_unsigned?: boolean;
  /** The vendor's download link; "" takes it off an app that has a file. */
  url?: string;
  remove_old?: boolean;
}

export type CustomDeviceAppStatus =
  | "available"
  | "installing"
  | "installed"
  | "failed";

export interface ICustomDeviceApp {
  id: number;
  name: string;
  version: string;
  size: number;
  status: CustomDeviceAppStatus;
  /** Why the last install failed. */
  problem?: string;
}

export interface ICustomDeviceAppsResponse {
  device_name: string;
  apps: ICustomDeviceApp[];
  /** Why nothing can be installed on this device right now, if so. */
  cannot_install?: string;
  open_requests: number;
  max_requests: number;
}

export interface ICustomAppRequestFormData {
  name: string;
  reason: string;
  url: string;
}

const base = "/latest/fleet/custom/apps";
const device = (token: string) =>
  `/latest/fleet/device/${encodeURIComponent(token)}/custom`;

const upload = (
  path: string,
  file: File,
  settings: ICustomAppSettingsFormData,
  onUploadProgress?: (event: AxiosProgressEvent) => void
): Promise<{ app: ICustomApp }> => {
  const form = new FormData();
  // The settings first: the server reads the form in order, and the file can be large.
  form.append("settings", JSON.stringify(settings));
  form.append("file", file);
  return sendRequestWithProgress({
    method: "POST",
    path,
    data: form,
    onUploadProgress,
  });
};

export default {
  list: (): Promise<ICustomAppsResponse> => sendRequest("GET", base),

  add: (
    file: File,
    settings: ICustomAppSettingsFormData,
    onUploadProgress?: (event: AxiosProgressEvent) => void
  ) => upload(base, file, settings, onUploadProgress),

  /** An app with a download link and no file. The server checks the link first. */
  addLink: (
    settings: ICustomAppSettingsFormData
  ): Promise<{ app: ICustomApp }> =>
    sendRequest("POST", `${base}/link`, settings),

  /** Takes the file off an app that also has a link. */
  removeFile: (id: number): Promise<{ app: ICustomApp }> =>
    sendRequest("DELETE", `${base}/${id}/file`),

  replaceFile: (
    id: number,
    file: File,
    settings: ICustomAppSettingsFormData,
    onUploadProgress?: (event: AxiosProgressEvent) => void
  ) => upload(`${base}/${id}/file`, file, settings, onUploadProgress),

  edit: (
    id: number,
    settings: ICustomAppSettingsFormData
  ): Promise<{ app: ICustomApp }> =>
    sendRequest("PATCH", `${base}/${id}`, settings),

  remove: (id: number) => sendRequest("DELETE", `${base}/${id}`),

  /** IT installs an app on a device, also one that is not offered to its group. */
  installOn: (id: number, hostId: number) =>
    sendRequest("POST", `${base}/${id}/install`, { host_id: hostId }),

  // --- signed in as the device ---

  deviceApps: (token: string): Promise<ICustomDeviceAppsResponse> =>
    sendRequest("GET", `${device(token)}/apps`),

  deviceInstall: (token: string, id: number) =>
    sendRequest("POST", `${device(token)}/apps/${id}/install`),

  deviceRequest: (token: string, request: ICustomAppRequestFormData) =>
    sendRequest("POST", `${device(token)}/app_requests`, request),
};
