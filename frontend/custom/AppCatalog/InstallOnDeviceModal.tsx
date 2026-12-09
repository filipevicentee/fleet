// CUSTOM: appcatalog. IT installs an app from the catalog on one device, from an "App
// requested" entry on the Notifications page. Any app of the catalog can be picked, also
// one that is not offered to the device's group.
import React, { useState } from "react";
import { useMutation, useQuery } from "react-query";

import Button from "components/buttons/Button";
import DataError from "components/DataError";
import DropdownWrapper from "components/forms/fields/DropdownWrapper";
import Modal from "components/Modal";
import Spinner from "components/Spinner";
import { notify } from "components/ToastNotification";
import { getErrorReason } from "interfaces/errors";

import customAppCatalogAPI, {
  ICustomApp,
  ICustomAppsResponse,
} from "./customAppCatalogAPI";
import { PLATFORM_NAMES } from "./helpers";
import { APPS_QUERY_KEY } from "./paths";

const baseClass = "custom-app-install-on";

interface IInstallOnDeviceModalProps {
  hostId: number;
  hostName: string;
  /** Fleet's platform of the device; only apps for it are offered. */
  hostPlatform?: string;
  /** What the person asked for, in their own words. */
  requested?: string;
  onExit: () => void;
  onQueued: () => void;
}

const InstallOnDeviceModal = ({
  hostId,
  hostName,
  hostPlatform,
  requested,
  onExit,
  onQueued,
}: IInstallOnDeviceModalProps) => {
  const [appId, setAppId] = useState<number | null>(null);

  const { data: apps, isLoading, isError } = useQuery<
    ICustomAppsResponse,
    Error,
    ICustomApp[]
  >(APPS_QUERY_KEY, () => customAppCatalogAPI.list(), {
    select: (data) =>
      (data.apps ?? []).filter(
        (a) => !hostPlatform || a.platform === hostPlatform
      ),
    // Always read again: the app may have been added a moment ago.
    staleTime: 0,
  });

  const { mutate: install, isLoading: isAsking } = useMutation(
    (id: number) => customAppCatalogAPI.installOn(id, hostId),
    {
      onSuccess: () => {
        notify.success(
          `The install was sent to ${hostName}. It starts when the device is online.`
        );
        onQueued();
      },
      onError: (err) => {
        notify.error(
          getErrorReason(err) ||
            "Couldn't start the install. Please try again.",
          { response: err }
        );
      },
    }
  );

  const renderBody = () => {
    if (isLoading) return <Spinner />;
    if (isError || !apps) {
      return <DataError description="The app catalog could not be loaded." />;
    }
    if (!apps.length) {
      return (
        <p>
          The app catalog has no app for this device. Add the app on the{" "}
          <b>App catalog</b> page first.
        </p>
      );
    }
    return (
      <>
        <p>
          Installs an app from the catalog on <b>{hostName}</b>, also one that
          is not offered to its group.
          {requested && (
            <>
              {" "}
              Asked for: <b>{requested}</b>
            </>
          )}
        </p>
        <DropdownWrapper
          name="custom-app-install-on"
          label="App"
          placeholder="Choose an app"
          value={appId === null ? undefined : String(appId)}
          options={apps.map((a) => ({
            value: String(a.id),
            label: `${a.name}${a.version ? ` ${a.version}` : ""} (${
              PLATFORM_NAMES[a.platform]
            })`,
          }))}
          onChange={(option) =>
            setAppId(option?.value ? Number(option.value) : null)
          }
        />
        <p className={`${baseClass}__note`}>
          The entry stays open. Mark it as done once the app is on the device.
        </p>
      </>
    );
  };

  return (
    <Modal title="Install on this device" onExit={onExit} className={baseClass}>
      <div className={`${baseClass}__content`}>
        {renderBody()}
        <div className="modal-cta-wrap">
          <Button
            onClick={() => appId !== null && install(appId)}
            disabled={appId === null || isAsking}
            isLoading={isAsking}
          >
            Install
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isAsking}>
            Cancel
          </Button>
        </div>
      </div>
    </Modal>
  );
};

export default InstallOnDeviceModal;
