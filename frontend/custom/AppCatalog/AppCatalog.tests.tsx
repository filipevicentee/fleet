// CUSTOM: appcatalog
import { screen, waitFor } from "@testing-library/react";
import React from "react";

import { createCustomRenderer } from "test/test-utils";

import AppCatalogPage, {
  groupsText,
  rowActions,
  sourceText,
} from "./AppCatalogPage";
import customAppCatalogAPI, {
  ICustomApp,
  ICustomAppsResponse,
  ICustomDeviceAppsResponse,
} from "./customAppCatalogAPI";
import DeviceAppsPage from "./DeviceAppsPage";
import { formatSize, kindOfFile } from "./helpers";
import InstallOnDeviceModal from "./InstallOnDeviceModal";

jest.mock("./customAppCatalogAPI");

const mockedAPI = customAppCatalogAPI as jest.Mocked<
  typeof customAppCatalogAPI
>;

const app = (id: number, patch: Partial<ICustomApp>): ICustomApp => ({
  id,
  name: "Slack",
  platform: "windows",
  kind: "msi",
  version: "4.41.0",
  file_name: "slack-x64.msi",
  size: 120 * 1024 * 1024,
  sha256: "ab".repeat(32),
  install_args: "",
  signer: "Slack Technologies, LLC",
  all_groups: true,
  group_ids: [],
  uploaded_by: "it@example.com",
  uploaded_at: "2026-12-01T10:00:00Z",
  url: "",
  url_signer: "",
  has_file: true,
  remove_old: false,
  ...patch,
});

const catalog: ICustomAppsResponse = {
  apps: [
    app(1, {}),
    app(2, {
      name: "7-Zip",
      kind: "exe",
      file_name: "7z2408-x64.exe",
      version: "24.08",
      size: 1600000,
      install_args: "/S",
      all_groups: false,
      group_ids: [2, 9],
    }),
    app(3, {
      name: "Zoom",
      platform: "darwin",
      kind: "pkg",
      file_name: "Zoom.pkg",
      all_groups: false,
      group_ids: [1],
    }),
  ],
  groups: [
    { id: 1, name: "Office" },
    { id: 2, name: "Depot" },
  ],
  ready: true,
  setting: "CUSTOM_APP_CATALOG_DIR",
  max_size: 4 * 1024 * 1024 * 1024,
};

const renderAs = (role: "admin" | "maintainer" | "observer") =>
  createCustomRenderer({
    withBackendMock: true,
    context: {
      app: {
        isGlobalAdmin: role === "admin",
        isGlobalMaintainer: role === "maintainer",
        isGlobalObserver: role === "observer",
      },
    },
  });

const installer = (name: string, size = 2048) => {
  const file = new File(["x"], name);
  Object.defineProperty(file, "size", { value: size });
  return file;
};

describe("helpers", () => {
  it("put a size and a file's kind into words", () => {
    expect(formatSize(512)).toBe("512 B");
    expect(formatSize(1600000)).toBe("1.5 MB");
    expect(formatSize(120 * 1024 * 1024)).toBe("120 MB");
    expect(formatSize(4 * 1024 * 1024 * 1024)).toBe("4.0 GB");
    expect(kindOfFile("Slack.MSIX")).toBe("msix");
    expect(kindOfFile("Setup.EXE")).toBe("exe");
    expect(kindOfFile("app.dmg")).toBe("");
  });

  it("say which groups get an app", () => {
    expect(groupsText(catalog.apps[0], catalog.groups)).toBe("All groups");
    expect(groupsText(catalog.apps[2], catalog.groups)).toBe("Office");
    // A group that no longer exists is not named.
    expect(groupsText(catalog.apps[1], catalog.groups)).toBe("Depot");
  });
});

describe("AppCatalogPage", () => {
  beforeEach(() => {
    jest.resetAllMocks();
    mockedAPI.list.mockResolvedValue(catalog);
    mockedAPI.add.mockResolvedValue({ app: catalog.apps[0] });
    mockedAPI.replaceFile.mockResolvedValue({ app: catalog.apps[0] });
    mockedAPI.edit.mockResolvedValue({ app: catalog.apps[0] });
    mockedAPI.remove.mockResolvedValue({});
    mockedAPI.addLink.mockResolvedValue({ app: catalog.apps[0] });
    mockedAPI.removeFile.mockResolvedValue({ app: catalog.apps[0] });
  });

  it("says where each app is installed from, and when its link failed", async () => {
    mockedAPI.list.mockResolvedValue({
      ...catalog,
      apps: [
        app(1, {}),
        app(5, {
          name: "Firefox",
          url: "https://download.example.org/latest?os=win64",
          url_signer: "Mozilla Corporation",
          link_problem: "The device could not download the installer.",
        }),
        app(6, {
          name: "Notepad++",
          url: "https://npp.example.org/npp.exe",
          has_file: false,
          file_name: "",
          link_checked_at: "2026-12-08T10:00:00Z",
        }),
      ],
    });
    renderAs("admin")(<AppCatalogPage />);
    const row = async (text: string) =>
      (await screen.findByText(text)).closest("tr");
    expect(await row("Slack")).toHaveTextContent(/slack-x64\.msi.*File/);
    expect(await row("Firefox")).toHaveTextContent(
      /download\.example\.org.*Link, then file.*Link failed: The device could not download/
    );
    expect(await row("Notepad++")).toHaveTextContent(/npp\.example\.org.*Link/);
    expect(await row("Notepad++")).not.toHaveTextContent("then file");
  });

  it("takes an .msix with no install options, and offers to remove the older version too", async () => {
    const { user } = renderAs("admin")(<AppCatalogPage />);
    await screen.findByText("Slack");
    await user.click(screen.getByRole("button", { name: "Add app" }));
    await screen.findByText("Choose file");
    const dialog = document.querySelector(".modal__content") as HTMLElement;
    expect(
      screen.queryByRole("checkbox", { name: "Remove the older version too" })
    ).not.toBeInTheDocument();
    await user.upload(
      dialog.querySelector('input[type="file"]') as HTMLInputElement,
      installer("Slack.msix")
    );
    expect(
      await screen.findByText(/installed for every user of the device/)
    ).toBeVisible();
    expect(
      screen.queryByText("Silent install options")
    ).not.toBeInTheDocument();
    await user.click(
      screen.getByRole("checkbox", { name: "Remove the older version too" })
    );
    await user.click(
      Array.from(dialog.querySelectorAll("button")).find(
        (b) => b.getAttribute("type") === "submit"
      ) as HTMLElement
    );
    await waitFor(() => expect(mockedAPI.add).toHaveBeenCalledTimes(1));
    expect(mockedAPI.add.mock.calls[0][0].name).toBe("Slack.msix");
    expect(mockedAPI.add.mock.calls[0][1]).toMatchObject({
      install_args: "",
      remove_old: true,
    });
  });

  it("lets a file go only while a link stays, and a file come only with a folder", () => {
    const labels = (a: ICustomApp, ready = true) =>
      rowActions(a, ready).map((o) => o.label);
    const both = app(1, { url: "https://x.example.org/a.msi" });
    const linkOnly = app(2, { ...both, has_file: false });
    expect(labels(app(3, {}))).toEqual(["Edit", "Replace file", "Remove"]);
    expect(labels(both)).toEqual([
      "Edit",
      "Replace file",
      "Remove file",
      "Remove",
    ]);
    expect(labels(linkOnly)).toEqual(["Edit", "Add file", "Remove"]);
    expect(labels(linkOnly, false)).toEqual(["Edit", "Remove"]);
    expect(sourceText(both)).toBe("Link, then file");
    expect(sourceText(linkOnly)).toBe("Link");
    expect(sourceText(app(3, {}))).toBe("File");
  });

  it("adds an app by its download link alone, or with a file as the fallback", async () => {
    const { user } = renderAs("admin")(<AppCatalogPage />);
    await screen.findByText("Slack");
    await user.click(screen.getByRole("button", { name: "Add app" }));
    const link = await screen.findByPlaceholderText("https://");
    const dialog = document.querySelector(".modal__content") as HTMLElement;
    const submit = () =>
      user.click(
        Array.from(dialog.querySelectorAll("button")).find(
          (b) => b.getAttribute("type") === "submit"
        ) as HTMLElement
      );

    await user.type(link, "http://dl.example.org/setup.msi");
    await submit();
    expect(
      await screen.findByText("Enter a link that starts with https://")
    ).toBeVisible();
    expect(mockedAPI.addLink).not.toHaveBeenCalled();

    await user.clear(link);
    await user.type(link, " https://dl.example.org/latest/setup.msi ");
    await submit();
    await waitFor(() => expect(mockedAPI.addLink).toHaveBeenCalledTimes(1));
    expect(mockedAPI.addLink.mock.calls[0][0]).toEqual({
      name: "",
      all_groups: true,
      group_ids: [],
      install_args: "",
      url: "https://dl.example.org/latest/setup.msi",
    });
    expect(mockedAPI.add).not.toHaveBeenCalled();

    // With a file too: one upload that carries the link.
    await user.click(await screen.findByRole("button", { name: "Add app" }));
    await user.type(
      await screen.findByPlaceholderText("https://"),
      "https://dl.example.org/latest/setup.msi"
    );
    const dialog2 = document.querySelector(".modal__content") as HTMLElement;
    await user.upload(
      dialog2.querySelector('input[type="file"]') as HTMLInputElement,
      installer("setup.msi")
    );
    await user.click(
      Array.from(dialog2.querySelectorAll("button")).find(
        (b) => b.getAttribute("type") === "submit"
      ) as HTMLElement
    );
    await waitFor(() => expect(mockedAPI.add).toHaveBeenCalledTimes(1));
    expect(mockedAPI.add.mock.calls[0][1]).toMatchObject({
      url: "https://dl.example.org/latest/setup.msi",
      allow_unsigned: false,
    });
    expect(mockedAPI.addLink).toHaveBeenCalledTimes(1);
  });

  it("lists each app with platform, version, size and groups", async () => {
    renderAs("maintainer")(<AppCatalogPage />);
    const row = async (text: string) =>
      (await screen.findByText(text)).closest("tr");
    expect(await row("Slack")).toHaveTextContent(
      /slack-x64\.msi.*Windows.*4\.41\.0.*120 MB.*All groups/
    );
    expect(await row("7-Zip")).toHaveTextContent(/Windows.*24\.08.*1\.5 MB/);
    expect(await row("Zoom")).toHaveTextContent(/macOS.*Office/);
    expect(screen.getByText(/about every 3 months/)).toBeVisible();
  });

  it("is not for observers", async () => {
    renderAs("observer")(<AppCatalogPage />);
    expect(
      await screen.findByText(/managed by admins and maintainers/)
    ).toBeVisible();
    expect(mockedAPI.list).not.toHaveBeenCalled();
    expect(
      screen.queryByRole("button", { name: "Add app" })
    ).not.toBeInTheDocument();
  });

  it("says which setting is missing while the server has no folder, and takes a link but no upload", async () => {
    mockedAPI.list.mockResolvedValue({ ...catalog, apps: [], ready: false });
    const { user } = renderAs("admin")(<AppCatalogPage />);
    expect(await screen.findByText("CUSTOM_APP_CATALOG_DIR")).toBeVisible();
    expect(screen.getByText("No apps yet")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Add app" }));
    expect(await screen.findByPlaceholderText("https://")).toBeVisible();
    expect(screen.getByText(/Files cannot be uploaded until/)).toBeVisible();
    expect(screen.queryByText("Choose file")).not.toBeInTheDocument();
  });

  it("asks for a link or a file, and for silent options when the file is an .exe", async () => {
    const { user } = renderAs("admin")(<AppCatalogPage />);
    await screen.findByText("Slack");
    await user.click(screen.getByRole("button", { name: "Add app" }));
    await screen.findByText("Choose file");
    const dialog = document.querySelector(".modal__content") as HTMLElement;
    const submit = () =>
      user.click(
        Array.from(dialog.querySelectorAll("button")).find(
          (b) => b.getAttribute("type") === "submit"
        ) as HTMLElement
      );

    await submit();
    expect(
      await screen.findByText("Enter a download link, or choose a file below")
    ).toBeVisible();
    expect(mockedAPI.add).not.toHaveBeenCalled();
    expect(mockedAPI.addLink).not.toHaveBeenCalled();

    const input = dialog.querySelector(
      'input[type="file"]'
    ) as HTMLInputElement;
    await user.upload(input, installer("7z2408-x64.exe"));
    await submit();
    expect(
      await screen.findByText("Enter the options that make it install silently")
    ).toBeVisible();
    expect(mockedAPI.add).not.toHaveBeenCalled();

    await user.type(screen.getByPlaceholderText("/S"), "/S");
    await submit();
    await waitFor(() => expect(mockedAPI.add).toHaveBeenCalledTimes(1));
    const [file, settings] = mockedAPI.add.mock.calls[0];
    expect(file.name).toBe("7z2408-x64.exe");
    expect(settings).toEqual({
      name: "",
      all_groups: true,
      group_ids: [],
      install_args: "/S",
      allow_unsigned: false,
    });
  });

  it("refuses a file that is too large or of another kind before sending it", async () => {
    const { user } = renderAs("admin")(<AppCatalogPage />);
    await screen.findByText("Slack");
    await user.click(screen.getByRole("button", { name: "Add app" }));
    await screen.findByText("Choose file");
    const dialog = document.querySelector(".modal__content") as HTMLElement;
    const input = dialog.querySelector(
      'input[type="file"]'
    ) as HTMLInputElement;
    await user.upload(input, installer("big.msi", catalog.max_size + 1));
    expect(
      await screen.findByText("Choose a file of 4.0 GB or less")
    ).toBeVisible();
    expect(screen.queryByText("big.msi")).not.toBeInTheDocument();
    expect(mockedAPI.add).not.toHaveBeenCalled();
  });

  it("offers an app to the ticked groups only, and wants at least one", async () => {
    const { user } = renderAs("admin")(<AppCatalogPage />);
    await screen.findByText("Slack");
    await user.click(screen.getByRole("button", { name: "Add app" }));
    await screen.findByText("Choose file");
    const dialog = document.querySelector(".modal__content") as HTMLElement;
    const input = dialog.querySelector(
      'input[type="file"]'
    ) as HTMLInputElement;
    await user.upload(input, installer("slack.msi"));
    const submit = () =>
      user.click(
        Array.from(dialog.querySelectorAll("button")).find(
          (b) => b.getAttribute("type") === "submit"
        ) as HTMLElement
      );

    await user.click(
      screen.getByRole("checkbox", {
        name: "All groups, and devices in no group",
      })
    );
    await submit();
    expect(await screen.findByText("Tick at least one group")).toBeVisible();
    await user.click(screen.getByRole("checkbox", { name: "Depot" }));
    await user.click(
      screen.getByRole("checkbox", {
        name: /Allow a file without a vendor signature/,
      })
    );
    await submit();
    await waitFor(() => expect(mockedAPI.add).toHaveBeenCalledTimes(1));
    expect(mockedAPI.add.mock.calls[0][1]).toMatchObject({
      all_groups: false,
      group_ids: [2],
      allow_unsigned: true,
    });
  });
});

describe("DeviceAppsPage", () => {
  const device: ICustomDeviceAppsResponse = {
    device_name: "PC-7",
    apps: [
      {
        id: 1,
        name: "Slack",
        version: "4.41.0",
        size: 1024,
        status: "available",
      },
      {
        id: 2,
        name: "7-Zip",
        version: "24.08",
        size: 1024,
        status: "installing",
      },
      { id: 3, name: "Zoom", version: "", size: 1024, status: "installed" },
      {
        id: 4,
        name: "Figma",
        version: "1",
        size: 1024,
        status: "failed",
        problem: "The installer ended with an error.",
      },
    ],
    open_requests: 0,
    max_requests: 5,
  };
  const page = () => <DeviceAppsPage params={{ device_auth_token: "tok" }} />;
  const render = createCustomRenderer({ withBackendMock: true });

  beforeEach(() => {
    jest.resetAllMocks();
    mockedAPI.deviceApps.mockResolvedValue(device);
    mockedAPI.deviceInstall.mockResolvedValue({});
    mockedAPI.deviceRequest.mockResolvedValue({});
  });

  it("shows each app's state: Install, Installing, Installed, Failed – Try again", async () => {
    const { user } = render(page());
    expect(await screen.findByText("PC-7")).toBeVisible();
    expect(mockedAPI.deviceApps).toHaveBeenCalledWith("tok");
    expect(screen.getByText("Installing…")).toBeVisible();
    expect(screen.getByText("Installed")).toBeVisible();
    expect(
      screen.getByText("The installer ended with an error.")
    ).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Install Slack" }));
    await waitFor(() =>
      expect(mockedAPI.deviceInstall).toHaveBeenCalledWith("tok", 1)
    );
    await user.click(
      screen.getByRole("button", { name: "Failed, try again: Figma" })
    );
    await waitFor(() =>
      expect(mockedAPI.deviceInstall).toHaveBeenCalledWith("tok", 4)
    );
  });

  it("says why when the server refuses an install", async () => {
    mockedAPI.deviceInstall.mockRejectedValue({
      data: {
        errors: [{ name: "base", reason: "Too many installs waiting." }],
      },
    });
    const { user } = render(page());
    await user.click(
      await screen.findByRole("button", { name: "Install Slack" })
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Too many installs waiting."
    );
  });

  it("offers nothing to install when the device cannot install", async () => {
    mockedAPI.deviceApps.mockResolvedValue({
      ...device,
      cannot_install: "This device's agent cannot run scripts.",
    });
    render(page());
    expect(
      await screen.findByText("This device's agent cannot run scripts.")
    ).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Install Slack" })
    ).toBeDisabled();
  });

  it("tells the person to open the page again when the token no longer works", async () => {
    mockedAPI.deviceApps.mockRejectedValue({ status: 401 });
    render(page());
    expect(await screen.findByText(/it has expired/)).toBeVisible();
    expect(
      screen.queryByRole("button", { name: "Request an app" })
    ).not.toBeInTheDocument();
  });

  it("takes no further request while the device has as many waiting as allowed", async () => {
    mockedAPI.deviceApps.mockResolvedValue({ ...device, open_requests: 5 });
    render(page());
    expect(
      await screen.findByRole("button", { name: "Request an app" })
    ).toBeDisabled();
    expect(screen.getByText(/5 requests waiting for IT/)).toBeVisible();
  });

  it("wants a name, a web address and a reason for a request", async () => {
    const { user } = render(page());
    await user.click(
      await screen.findByRole("button", { name: "Request an app" })
    );
    await user.click(screen.getByRole("button", { name: "Send request" }));
    expect(await screen.findByText("Enter the app's name")).toBeVisible();
    expect(screen.getByText("Say what you need the app for")).toBeVisible();
    expect(screen.getByText("Enter the web address of the app")).toBeVisible();
    expect(mockedAPI.deviceRequest).not.toHaveBeenCalled();

    await user.type(screen.getByPlaceholderText("Name of the app"), " Figma ");
    await user.type(
      screen.getByPlaceholderText("https://"),
      "ftp://figma.com/app"
    );
    await user.type(
      document.querySelector("textarea") as HTMLElement,
      "For the design team"
    );
    await user.click(screen.getByRole("button", { name: "Send request" }));
    expect(
      await screen.findByText("Enter a web address that starts with https://")
    ).toBeVisible();
    expect(mockedAPI.deviceRequest).not.toHaveBeenCalled();

    const url = screen.getByPlaceholderText("https://");
    await user.clear(url);
    await user.type(url, "https://figma.com/downloads");
    await user.click(screen.getByRole("button", { name: "Send request" }));
    await waitFor(() =>
      expect(mockedAPI.deviceRequest).toHaveBeenCalledWith("tok", {
        name: "Figma",
        reason: "For the design team",
        url: "https://figma.com/downloads",
      })
    );
    expect(
      await screen.findByText(/Your request was sent to IT/)
    ).toBeVisible();
  });
});

describe("InstallOnDeviceModal", () => {
  beforeEach(() => {
    jest.resetAllMocks();
    mockedAPI.list.mockResolvedValue(catalog);
    mockedAPI.installOn.mockResolvedValue({});
  });

  it("offers only apps for the device's platform", async () => {
    const { user } = renderAs("admin")(
      <InstallOnDeviceModal
        hostId={7}
        hostName="Mac-7"
        hostPlatform="darwin"
        onExit={jest.fn()}
        onQueued={jest.fn()}
      />
    );
    await user.click(await screen.findByText("Choose an app"));
    expect(await screen.findByText("Zoom 4.41.0 (macOS)")).toBeVisible();
    expect(screen.queryByText(/Slack/)).not.toBeInTheDocument();
  });

  it("installs the picked app on the device", async () => {
    const onQueued = jest.fn();
    const { user } = renderAs("admin")(
      <InstallOnDeviceModal
        hostId={7}
        hostName="PC-7"
        requested="seven zip"
        onExit={jest.fn()}
        onQueued={onQueued}
      />
    );
    expect(await screen.findByText("seven zip")).toBeVisible();
    const install = screen.getByRole("button", { name: "Install" });
    expect(install).toBeDisabled();
    await user.click(screen.getByText("Choose an app"));
    await user.click(await screen.findByText("7-Zip 24.08 (Windows)"));
    await user.click(install);
    await waitFor(() => expect(mockedAPI.installOn).toHaveBeenCalledWith(2, 7));
    await waitFor(() => expect(onQueued).toHaveBeenCalled());
  });
});
