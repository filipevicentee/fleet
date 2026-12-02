/* eslint-disable react/prop-types, react/no-unused-prop-types */
// (table cell renderers, as in Fleet's own table configs)
// CUSTOM: recoverykeys. The recovery key archive: keys of devices that were deleted from
// Fleet. Admins only. A key from here is never attached to a device by itself (a device
// that returns is a new device to Fleet); an admin looks it up and opens it, and that is
// recorded like every other reveal.
import React, { useContext, useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "react-query";

import Button from "components/buttons/Button";
import DataError from "components/DataError";
import EmptyState from "components/EmptyState";
import { HumanTimeDiffWithDateTip } from "components/HumanTimeDiffWithDateTip";
import MainContent from "components/MainContent";
import Modal from "components/Modal";
import PageDescription from "components/PageDescription";
import Spinner from "components/Spinner";
import TableContainer from "components/TableContainer";
import TextCell from "components/TableContainer/DataTable/TextCell";
import { ITableQueryData } from "components/TableContainer/TableContainer";
import TableCount from "components/TableContainer/TableCount";
import { notify } from "components/ToastNotification";
import { AppContext } from "context/app";
import { getErrorReason } from "interfaces/errors";
import { stringToClipboard } from "utilities/copy_text";

import customRecoveryKeyAPI, {
  ICustomArchivedKey,
  ICustomRevealedKey,
} from "./customRecoveryKeyAPI";
import { AUTO_HIDE_MS, RecoveryKeyValue } from "./RecoveryKeyCard";

const baseClass = "custom-recovery-key";

interface ICell<T, V = string> {
  cell: { value: V };
  row: { original: T };
}

export const archivedDeviceName = (k: ICustomArchivedKey) =>
  k.host_name || k.computer || k.hostname || `Device ${k.host_id}`;

interface IOpenKeyModalProps {
  archived: ICustomArchivedKey;
  onExit: () => void;
  onShown: () => void;
}

/** Asks first, then shows the key. Closing it, or a minute passing, hides the key again. */
const OpenKeyModal = ({ archived, onExit, onShown }: IOpenKeyModalProps) => {
  const [shown, setShown] = useState<ICustomRevealedKey | null>(null);
  const [isFetching, setIsFetching] = useState(false);
  const name = archivedDeviceName(archived);

  // The latest onExit without restarting the timer when the page re-renders.
  const exit = useRef(onExit);
  exit.current = onExit;
  useEffect(() => {
    if (!shown) return undefined;
    const timer = setTimeout(() => exit.current(), AUTO_HIDE_MS);
    return () => clearTimeout(timer);
  }, [shown]);

  const show = async () => {
    setIsFetching(true);
    try {
      const resp = await customRecoveryKeyAPI.revealArchived(archived.id);
      if (resp.keys?.[0]) setShown(resp.keys[0]);
      onShown();
    } catch (err) {
      notify.error(getErrorReason(err) || "Couldn't get the recovery key.", {
        response: err,
      });
    } finally {
      setIsFetching(false);
    }
  };

  const copy = async () => {
    if (!shown) return;
    try {
      await stringToClipboard(shown.recovery_password);
      notify.success("Recovery key copied.");
    } catch {
      notify.error("Couldn't copy the key. Copy it by hand.");
    }
  };

  return (
    <Modal title={`Recovery key of ${name}`} onExit={onExit}>
      <div className={`${baseClass}__open`}>
        {shown ? (
          <RecoveryKeyValue info={shown} password={shown.recovery_password} />
        ) : (
          <p>
            <b>{name}</b> was deleted from Fleet. Showing its recovery key is
            recorded with your name and appears under Notifications. Make sure
            the device in front of you really is this one: compare the key ID on
            its BitLocker recovery screen with <b>{archived.recovery_key_id}</b>
            .
          </p>
        )}
        <div className="modal-cta-wrap">
          {shown ? (
            <Button onClick={copy} icon="copy">
              Copy key
            </Button>
          ) : (
            <Button onClick={show} isLoading={isFetching} disabled={isFetching}>
              Show key
            </Button>
          )}
          <Button variant="secondary" onClick={onExit} disabled={isFetching}>
            {shown ? "Close" : "Cancel"}
          </Button>
        </div>
      </div>
    </Modal>
  );
};

const RecoveryKeyArchivePage = () => {
  const { isGlobalAdmin } = useContext(AppContext);
  const queryClient = useQueryClient();
  // What is typed into the table's search box (the table waits for a pause in typing).
  const [search, setSearch] = useState("");
  const [opening, setOpening] = useState<ICustomArchivedKey | null>(null);
  const debounced = search.trim();

  const { data: keys, isLoading, isError } = useQuery<
    { keys: ICustomArchivedKey[] },
    Error,
    ICustomArchivedKey[]
  >(
    ["custom-recovery-key-archive", debounced],
    () => customRecoveryKeyAPI.archive(debounced),
    {
      select: (data) => data.keys ?? [],
      keepPreviousData: true,
      enabled: !!isGlobalAdmin,
      retry: false,
    }
  );

  const columns = [
    {
      title: "Device",
      Header: "Device",
      accessor: "host_name",
      disableSortBy: true,
      Cell: (props: ICell<ICustomArchivedKey>) => (
        <TextCell value={archivedDeviceName(props.row.original)} />
      ),
    },
    {
      title: "Serial number",
      Header: "Serial number",
      accessor: "hardware_serial",
      disableSortBy: true,
      Cell: (props: ICell<ICustomArchivedKey>) => (
        <TextCell value={props.cell.value} />
      ),
    },
    {
      title: "Key ID",
      Header: "Key ID",
      accessor: "recovery_key_id",
      disableSortBy: true,
      Cell: (props: ICell<ICustomArchivedKey>) => (
        <TextCell value={props.cell.value} />
      ),
    },
    {
      title: "Stored in Fleet",
      Header: "Stored in Fleet",
      accessor: "stored_at",
      disableSortBy: true,
      Cell: (props: ICell<ICustomArchivedKey>) => (
        <HumanTimeDiffWithDateTip timeString={props.cell.value} />
      ),
    },
    {
      title: "Last shown",
      Header: "Last shown",
      accessor: "last_viewed_at",
      disableSortBy: true,
      Cell: (props: ICell<ICustomArchivedKey, string | undefined>) =>
        props.cell.value ? (
          <HumanTimeDiffWithDateTip timeString={props.cell.value} />
        ) : (
          <TextCell value="Never" />
        ),
    },
    {
      title: "",
      Header: "",
      id: "actions",
      accessor: "id",
      disableSortBy: true,
      Cell: (props: ICell<ICustomArchivedKey, number>) => (
        <div className={`${baseClass}__row-action`}>
          <Button
            variant="secondary"
            size="small"
            ariaLabel={`Show the recovery key of ${archivedDeviceName(
              props.row.original
            )}`}
            onClick={() => setOpening(props.row.original)}
          >
            Show key
          </Button>
        </div>
      ),
    },
  ];

  const renderBody = () => {
    if (!isGlobalAdmin) {
      return (
        <DataError description="Only admins can open the recovery key archive." />
      );
    }
    if (isLoading && !keys) return <Spinner />;
    // On an error the table stays, with its search box, so that the search can be changed.
    return (
      <TableContainer
        className={`${baseClass}__table`}
        isLoading={false}
        columnConfigs={columns}
        data={isError ? [] : keys ?? []}
        resultsTitle="keys"
        showMarkAllPages={false}
        isAllPagesSelected={false}
        isClientSidePagination
        disableMultiRowSelect
        disableHighlightOnHover
        searchable
        inputPlaceHolder="Search by serial number, name or key ID"
        defaultSearchQuery={search}
        onQueryChange={(query: ITableQueryData) =>
          setSearch(query.searchQuery ?? "")
        }
        renderCount={() =>
          !isError && keys?.length ? (
            <TableCount name="keys" count={keys.length} />
          ) : null
        }
        emptyComponent={() => {
          if (isError) {
            return <DataError description="The archive could not be loaded." />;
          }
          return (
            <EmptyState
              header={debounced ? "No key matches" : "The archive is empty"}
              info={
                debounced
                  ? "Try the serial number, or the first characters of the key ID shown on the BitLocker recovery screen."
                  : "When a device with a stored recovery key is deleted from Fleet, its key is kept here."
              }
            />
          );
        }}
      />
    );
  };

  return (
    <MainContent className={baseClass}>
      <div className={`${baseClass}__header-wrap`}>
        <div className={`${baseClass}__header`}>
          <h1>Recovery key archive</h1>
        </div>
        <PageDescription content="Recovery keys of devices that were deleted from Fleet. A device that is added again does not get its old key back by itself." />
      </div>
      {renderBody()}
      {opening && (
        <OpenKeyModal
          archived={opening}
          onExit={() => setOpening(null)}
          onShown={() =>
            queryClient.invalidateQueries(["custom-recovery-key-archive"])
          }
        />
      )}
    </MainContent>
  );
};

export default RecoveryKeyArchivePage;
