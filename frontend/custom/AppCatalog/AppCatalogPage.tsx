/* eslint-disable react/prop-types, react/no-unused-prop-types */
// (table cell renderers, as in Fleet's own table configs)
// CUSTOM: appcatalog. The App catalog page (admins and maintainers): the installer files
// IT uploaded, and which groups each is offered to. People install them from their own
// device's App catalog page (DeviceAppsPage), opened from the tray icon.

import React, { useContext, useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "react-query";

import ActionsDropdown from "components/ActionsDropdown";
import Button from "components/buttons/Button";
import DataError from "components/DataError";
import EmptyState from "components/EmptyState";
import { HumanTimeDiffWithDateTip } from "components/HumanTimeDiffWithDateTip";
import InfoBanner from "components/InfoBanner";
import MainContent from "components/MainContent";
import Modal from "components/Modal";
import PageDescription from "components/PageDescription";
import Spinner from "components/Spinner";
import TableContainer from "components/TableContainer";
import TextCell from "components/TableContainer/DataTable/TextCell";
import TableCount from "components/TableContainer/TableCount";
import { notify } from "components/ToastNotification";
import TooltipTruncatedText from "components/TooltipTruncatedText";
import { AppContext } from "context/app";
import { getErrorReason } from "interfaces/errors";

import AppFormModal, { AppFormMode } from "./AppFormModal";
import customAppCatalogAPI, {
  ICustomApp,
  ICustomAppGroup,
  ICustomAppsResponse,
} from "./customAppCatalogAPI";
import { formatSize, PLATFORM_NAMES } from "./helpers";
import { APPS_QUERY_KEY } from "./paths";

const baseClass = "custom-app-catalog";

interface ICell<T, V = string> {
  cell: { value: V };
  row: { original: T };
}

/** "All groups", or the names of the groups the app is offered to. */
export const groupsText = (app: ICustomApp, groups: ICustomAppGroup[]) => {
  if (app.all_groups) return "All groups";
  const names = groups
    .filter((g) => app.group_ids.includes(g.id))
    .map((g) => g.name);
  return names.length ? names.join(", ") : "No group";
};

interface IDeleteAppModalProps {
  app: ICustomApp;
  onExit: () => void;
  onDeleted: () => void;
}

const DeleteAppModal = ({ app, onExit, onDeleted }: IDeleteAppModalProps) => {
  const { mutate: remove, isLoading } = useMutation(
    () => customAppCatalogAPI.remove(app.id),
    {
      onSuccess: () => {
        notify.success("App removed from the catalog.");
        onDeleted();
      },
      onError: (err) => {
        notify.error(getErrorReason(err) || "Couldn't remove the app.", {
          response: err,
        });
      },
    }
  );
  return (
    <Modal title="Remove app" onExit={onExit}>
      <>
        <p>
          <b>{app.name}</b> leaves the catalog
          {app.has_file
            ? " and its installer file is deleted from the Fleet server"
            : ""}
          . Devices that have it installed keep it.
        </p>
        <div className="modal-cta-wrap">
          <Button
            variant="alert"
            onClick={() => remove()}
            isLoading={isLoading}
            disabled={isLoading}
          >
            Remove
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isLoading}>
            Cancel
          </Button>
        </div>
      </>
    </Modal>
  );
};

interface IRemoveFileModalProps {
  app: ICustomApp;
  onExit: () => void;
  onRemoved: () => void;
}

const RemoveFileModal = ({ app, onExit, onRemoved }: IRemoveFileModalProps) => {
  const { mutate: remove, isLoading } = useMutation(
    () => customAppCatalogAPI.removeFile(app.id),
    {
      onSuccess: () => {
        notify.success("File removed. The app is installed from its link.");
        onRemoved();
      },
      onError: (err) => {
        notify.error(getErrorReason(err) || "Couldn't remove the file.", {
          response: err,
        });
      },
    }
  );
  return (
    <Modal title="Remove file" onExit={onExit}>
      <>
        <p>
          <b>{app.file_name}</b> is deleted from the Fleet server.{" "}
          <b>{app.name}</b> stays in the catalog and is installed from its
          download link alone: when the link does not work, the install fails.
        </p>
        <div className="modal-cta-wrap">
          <Button
            variant="alert"
            onClick={() => remove()}
            isLoading={isLoading}
            disabled={isLoading}
          >
            Remove file
          </Button>
          <Button variant="secondary" onClick={onExit} disabled={isLoading}>
            Cancel
          </Button>
        </div>
      </>
    </Modal>
  );
};

/** What can be done to an app: a file can go only while a link stays. */
export const rowActions = (app: ICustomApp, filesReady: boolean) => {
  const actions = [{ label: "Edit", value: "edit" }];
  if (filesReady) {
    actions.push({
      label: app.has_file ? "Replace file" : "Add file",
      value: "replace",
    });
  }
  if (app.has_file && app.url) {
    actions.push({ label: "Remove file", value: "remove-file" });
  }
  actions.push({ label: "Remove", value: "remove" });
  return actions;
};

/** Where devices get the installer from, in the order they try. */
export const sourceText = (app: ICustomApp) => {
  if (app.url && app.has_file) return "Link, then file";
  return app.url ? "Link" : "File";
};

const hostOfLink = (link: string) => {
  try {
    return new URL(link).hostname;
  } catch {
    return link;
  }
};

const AppCatalogPage = () => {
  const { isGlobalAdmin, isGlobalMaintainer } = useContext(AppContext);
  const canManage = !!(isGlobalAdmin || isGlobalMaintainer);
  const queryClient = useQueryClient();
  const [form, setForm] = useState<{
    mode: AppFormMode;
    app?: ICustomApp;
  } | null>(null);
  const [removing, setRemoving] = useState<ICustomApp | null>(null);
  const [removingFile, setRemovingFile] = useState<ICustomApp | null>(null);

  const { data, isLoading, isError } = useQuery<ICustomAppsResponse, Error>(
    APPS_QUERY_KEY,
    () => customAppCatalogAPI.list(),
    { enabled: canManage }
  );
  const refresh = () => queryClient.invalidateQueries(APPS_QUERY_KEY);

  const groups = data?.groups;
  const filesReady = !!data?.ready;
  const columns = useMemo(
    () => [
      {
        title: "App",
        Header: "App",
        accessor: "name",
        disableSortBy: true,
        Cell: (props: ICell<ICustomApp>) => (
          <div className={`${baseClass}__app`}>
            <TooltipTruncatedText value={props.cell.value} />
            <span className={`${baseClass}__file`}>
              <TooltipTruncatedText
                value={
                  props.row.original.url
                    ? hostOfLink(props.row.original.url)
                    : props.row.original.file_name
                }
              />
            </span>
          </div>
        ),
      },
      {
        title: "Installed from",
        Header: "Installed from",
        accessor: "url",
        disableSortBy: true,
        Cell: (props: ICell<ICustomApp>) => (
          <div className={`${baseClass}__app`}>
            <span>{sourceText(props.row.original)}</span>
            {props.row.original.link_problem && (
              <span className={`${baseClass}__link-problem`}>
                <TooltipTruncatedText
                  value={`Link failed: ${props.row.original.link_problem}`}
                />
              </span>
            )}
          </div>
        ),
      },
      {
        title: "Platform",
        Header: "Platform",
        accessor: "platform",
        disableSortBy: true,
        Cell: (props: ICell<ICustomApp, ICustomApp["platform"]>) => (
          <TextCell
            value={PLATFORM_NAMES[props.cell.value] ?? props.cell.value}
          />
        ),
      },
      {
        title: "Version",
        Header: "Version",
        accessor: "version",
        disableSortBy: true,
        Cell: (props: ICell<ICustomApp>) => (
          <TextCell value={props.cell.value} />
        ),
      },
      {
        title: "Size",
        Header: "Size",
        accessor: "size",
        disableSortBy: true,
        Cell: (props: ICell<ICustomApp, number>) => (
          <TextCell value={formatSize(props.cell.value)} />
        ),
      },
      {
        title: "Offered to",
        Header: "Offered to",
        accessor: "all_groups",
        disableSortBy: true,
        Cell: (props: ICell<ICustomApp, boolean>) => (
          <TooltipTruncatedText
            value={groupsText(props.row.original, groups ?? [])}
          />
        ),
      },
      {
        title: "Checked",
        Header: "Checked",
        accessor: "uploaded_at",
        disableSortBy: true,
        // When the file was uploaded, or (with no file) when the link was last checked.
        Cell: (props: ICell<ICustomApp>) => (
          <HumanTimeDiffWithDateTip
            timeString={
              props.row.original.has_file
                ? props.cell.value
                : props.row.original.link_checked_at ?? props.cell.value
            }
          />
        ),
      },
      {
        title: "",
        Header: "",
        accessor: "id",
        id: "actions",
        disableSortBy: true,
        Cell: (props: ICell<ICustomApp, number>) => (
          <ActionsDropdown
            placeholder="Actions"
            menuAlign="right"
            options={rowActions(props.row.original, filesReady)}
            onChange={(value: string) => {
              const app = props.row.original;
              if (value === "remove") setRemoving(app);
              else if (value === "remove-file") setRemovingFile(app);
              else setForm({ mode: value as AppFormMode, app });
            }}
          />
        ),
      },
    ],
    [groups, filesReady]
  );

  const renderBody = () => {
    if (!canManage) {
      return (
        <DataError description="The App catalog is managed by admins and maintainers." />
      );
    }
    if (isLoading) return <Spinner />;
    if (isError || !data) {
      return <DataError description="The App catalog could not be loaded." />;
    }
    return (
      <>
        {!data.ready && (
          <InfoBanner color="yellow">
            The App catalog has no folder for its files yet. Set{" "}
            <code>{data.setting}</code> on the Fleet server to a folder that is
            kept outside the container, then restart it. Until then apps can be
            added with a download link only; files cannot be uploaded.
          </InfoBanner>
        )}
        <InfoBanner>
          An app with a download link installs whatever the vendor offers there
          at that moment. Files kept here are not updated by themselves: put the
          vendor&apos;s current installer in each one&apos;s place about every 3
          months (Actions &gt; Replace file); in between, apps keep themselves
          up to date with their own updaters.
        </InfoBanner>
        <TableContainer
          className={`${baseClass}__table`}
          isLoading={false}
          columnConfigs={columns}
          data={data.apps}
          defaultSortHeader="name"
          defaultSortDirection="asc"
          resultsTitle="apps"
          showMarkAllPages={false}
          isAllPagesSelected={false}
          isClientSidePagination
          disableMultiRowSelect
          disableHighlightOnHover
          renderCount={() =>
            data.apps.length ? (
              <TableCount name="apps" count={data.apps.length} />
            ) : null
          }
          emptyComponent={() => (
            <EmptyState
              header="No apps yet"
              info="Add an app by the vendor's download link, an installer file (.msi, .exe or .msix for Windows, .pkg for Mac), or both. People then install it from the App catalog entry of the tray icon on their device."
            />
          )}
        />
      </>
    );
  };

  return (
    <MainContent className={baseClass}>
      <div className={`${baseClass}__header-wrap`}>
        <div className={`${baseClass}__header`}>
          <h1>App catalog</h1>
          {canManage && (
            <Button onClick={() => setForm({ mode: "add" })} disabled={!data}>
              Add app
            </Button>
          )}
        </div>
        <PageDescription content="Apps people can install on their own device, without an administrator password and without asking IT." />
      </div>
      {renderBody()}
      {form && data && (
        <AppFormModal
          mode={form.mode}
          app={form.app}
          groups={data.groups}
          maxSize={data.max_size}
          filesReady={data.ready}
          onExit={() => setForm(null)}
          onSaved={() => {
            setForm(null);
            refresh();
          }}
        />
      )}
      {removingFile && (
        <RemoveFileModal
          app={removingFile}
          onExit={() => setRemovingFile(null)}
          onRemoved={() => {
            setRemovingFile(null);
            refresh();
          }}
        />
      )}
      {removing && (
        <DeleteAppModal
          app={removing}
          onExit={() => setRemoving(null)}
          onDeleted={() => {
            setRemoving(null);
            refresh();
          }}
        />
      )}
    </MainContent>
  );
};

export default AppCatalogPage;
