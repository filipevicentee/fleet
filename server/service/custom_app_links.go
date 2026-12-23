// CUSTOM: appcatalog. The vendor's download link of an app: devices fetch the installer
// from there first, and only fall back to the file kept on the Fleet server (if any).
// A link has no SHA-256 to pin (it gives the vendor's current version), so what it gives
// must carry the vendor's signature: the server reads the signer when the link is saved,
// and a device installs only a file with a valid signature by that same name.
package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/fleetdm/fleet/v4/pkg/file"
	"github.com/fleetdm/fleet/v4/pkg/fleethttp"
	"github.com/fleetdm/fleet/v4/server/contexts/ctxerr"
	"github.com/fleetdm/fleet/v4/server/fleet"
)

const (
	customAppLinkMaxLen = 1000
	// customAppLinkCheckTimeout is how long the server takes at most to fetch what a link
	// gives, when the link is saved.
	customAppLinkCheckTimeout = 30 * time.Minute
)

var customAppLinkChecking sync.Mutex

// customAppLinkAllowHTTP lets the tests use a local server without TLS.
var customAppLinkAllowHTTP = false

// customAppLinkProblem says what is wrong with a download link as typed, or "".
func customAppLinkProblem(link string) string {
	if problem := customAppTextProblem(link, customAppLinkMaxLen); problem != "" {
		return "The link " + problem
	}
	u, err := url.Parse(link)
	switch {
	case err != nil || u.Host == "" || strings.ContainsAny(link, " \t"):
		return "Enter the vendor's download link, starting with https://"
	case u.Scheme != "https" && !(customAppLinkAllowHTTP && u.Scheme == "http"):
		return "The link must start with https://"
	case u.User != nil:
		return "The link must not contain a user name or password"
	}
	return ""
}

// customAppLinkInfo is what the server found behind a link.
type customAppLinkInfo struct {
	Kind      string
	Package   string
	PackageV  string
	Signer    string
	SignerID  string
	Name      string
	Version   string
	Inventory string
	BundleID  string
	Size      uint64
	// What the vendor's server calls this very file: sent back at the next check, so the
	// file is only downloaded again when it changed.
	ETag         string
	LastModified string
}

// customAppCheckLink downloads what the link gives, once, to see that it is an installer
// signed by its vendor, and who that is. Nothing of it is kept. Fleet's own HTTP client
// is used, which refuses addresses inside the server's network.
func customAppCheckLink(ctx context.Context, link string) (*customAppLinkInfo, error) {
	info, _, err := customAppCheckLinkSince(ctx, link, "", "")
	return info, err
}

// customAppCheckLinkSince is customAppCheckLink for a link that was checked before: with
// what the vendor's server called the file then, it is asked whether the file changed,
// and unchanged is true (and nothing was downloaded) when it says no.
func customAppCheckLinkSince(ctx context.Context, link, etag, lastModified string) (_ *customAppLinkInfo, unchanged bool, _ error) {
	info, err := customAppCheckLinkInner(ctx, link, etag, lastModified)
	if errors.Is(err, errCustomAppLinkUnchanged) {
		return nil, true, nil
	}
	return info, false, err
}

var errCustomAppLinkUnchanged = errors.New("the link gives the same file as before")

func customAppCheckLinkInner(ctx context.Context, link, etag, lastModified string) (*customAppLinkInfo, error) {
	if problem := customAppLinkProblem(link); problem != "" {
		return nil, fleet.NewInvalidArgumentError("url", problem)
	}
	refuse := func(why string) error { return fleet.NewInvalidArgumentError("url", why) }

	ctx, cancel := context.WithTimeout(ctx, customAppLinkCheckTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return nil, refuse("Enter the vendor's download link, starting with https://")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	} else if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}
	// One at a time: each can take up to 4 GB of disk for some minutes.
	if !customAppLinkChecking.TryLock() {
		return nil, &fleet.ConflictError{Message: "Another download link is being checked just now. Try again in a few minutes."}
	}
	defer customAppLinkChecking.Unlock()
	client := fleethttp.NewClient(fleethttp.WithNoTimeout(), fleethttp.WithResponseHeaderTimeout(time.Minute))
	// As for the link itself: nothing on the way may leave https.
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if customAppLinkProblem(next.URL.String()) != "" {
			return errors.New("the link sends on to an address that is not plain https")
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		customCoreLogError(ctx, "app catalog: check a download link", err)
		if errors.Is(err, fleethttp.ErrPrivateNetworkBlocked) {
			return nil, refuse("The link points into the Fleet server's own network, which the server does not fetch from. Upload the installer as a file instead")
		}
		return nil, refuse("The Fleet server could not download from this link. Check the link, and that the server can reach the internet")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified && (etag != "" || lastModified != "") {
		return nil, errCustomAppLinkUnchanged
	}
	if resp.StatusCode != http.StatusOK {
		return nil, refuse(fmt.Sprintf("The link does not give a file (the site answered %d)", resp.StatusCode))
	}

	// Next to the installers when there is such a folder (the container's own temporary
	// folder may be small), else in the system's.
	tmp, err := os.CreateTemp(customAppCatalog.dir, customAppUploadPrefix+"link-*")
	if err != nil {
		return nil, ctxerr.Wrap(ctx, err, "make a file for the link's download")
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, customAppMaxSize+1))
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	switch {
	case err != nil:
		customCoreLogError(ctx, "app catalog: download from a link", err)
		return nil, refuse("The download from this link was cut off. Try again")
	case n > customAppMaxSize:
		return nil, refuse(fmt.Sprintf("The link gives a file larger than %d GB", customAppMaxSize>>30))
	}

	head := make([]byte, 8)
	if f, err := os.Open(tmp.Name()); err == nil {
		got, _ := io.ReadFull(f, head)
		head = head[:got]
		_ = f.Close()
	}
	info := &customAppLinkInfo{Kind: customAppKindOfFile(tmp.Name(), head), Size: uint64(n)} //nolint:gosec // a file's size
	if v := resp.Header.Get("ETag"); len(v) <= 255 && v == customCleanText(v, 255) {
		info.ETag = v
	}
	if v := resp.Header.Get("Last-Modified"); len(v) <= 64 && v == customCleanText(v, 64) {
		info.LastModified = v
	}
	if info.Kind == "" {
		return nil, refuse("The link does not give a .msi, .exe, .msix or .pkg installer (a web page, perhaps). Use the vendor's direct download link")
	}
	signer, err := customReadAppSigner(tmp.Name(), info.Kind)
	switch {
	case errors.Is(err, errCustomAppNotSigned):
		return nil, refuse("The installer behind this link is not signed by its vendor. Only signed installers can be installed from a link; upload this one as a file instead")
	case err != nil:
		customCoreLogError(ctx, "app catalog: read the signature of a link's installer", err)
		return nil, refuse("The vendor signature of the installer behind this link could not be read. Upload it as a file instead")
	}
	if signer.Name != customCleanText(signer.Name, 255) {
		return nil, refuse("The vendor signature of the installer behind this link has a name Fleet cannot compare. Upload it as a file instead")
	}
	info.Signer, info.SignerID = signer.Name, signer.SubjectID
	if tfr, err := fleet.NewKeepFileReader(tmp.Name()); err == nil {
		if meta, err := file.ExtractInstallerMetadata(tfr); err == nil && meta != nil {
			info.Name, info.Version = customCleanText(meta.Name, customAppNameMaxLen), customCleanText(meta.Version, customAppVersionMaxLen)
			info.Inventory, info.BundleID = customCleanText(meta.Name, 255), customCleanText(meta.BundleIdentifier, 255)
		}
		_ = tfr.Close()
	}
	if info.Kind == customAppKindMSIX {
		if pkg, err := customReadMSIX(tmp.Name()); err == nil {
			info.Name, info.Version = customCleanText(pkg.DisplayName, customAppNameMaxLen), pkg.Version
			info.Inventory, info.Package, info.PackageV = customCleanText(pkg.DisplayName, 255), pkg.Name, pkg.Version
		}
	}
	return info, nil
}

// useLink puts a checked link on the app. An app with a file keeps its kind: both are
// installed with the same options.
func (a *customApp) useLink(link string, info *customAppLinkInfo) error {
	switch {
	case a.StoredName != "" && info.Kind != a.Kind:
		return fleet.NewInvalidArgumentError("url", fmt.Sprintf(
			"The link gives a .%s installer and the file kept in Fleet is a .%s. Both must be the same kind", info.Kind, a.Kind))
	case a.ID != 0 && customAppPlatformOfKind(info.Kind) != a.Platform:
		return fleet.NewInvalidArgumentError("url", "The link gives an installer for another platform than this app's")
	}
	if a.StoredName == "" {
		if a.Kind != info.Kind {
			a.InstallArgs = ""
		}
		a.Kind, a.Platform = info.Kind, customAppPlatformOfKind(info.Kind)
		a.Inventory, a.BundleID, a.Size = info.Inventory, info.BundleID, info.Size
		a.PackageName, a.PackageVersion = info.Package, info.PackageV
	}
	now := time.Now()
	a.SourceURL, a.URLSigner, a.URLSignerID, a.LinkCheckedAt = link, info.Signer, info.SignerID, &now
	a.LinkProblem, a.LinkProblemAt = "", nil
	a.linkChecked(info, now)
	return nil
}

func (a *customApp) dropLink() {
	a.SourceURL, a.URLSigner, a.URLSignerID, a.LinkCheckedAt, a.LinkProblem, a.LinkProblemAt = "", "", "", nil, "", nil
	a.LinkVersion, a.LinkETag, a.LinkLastModified, a.LinkRecheckAt, a.LinkCheckProblem = "", "", "", nil, ""
}

// customAppLinkNote records on the app that its link failed on a device (or works again).
func customAppLinkNote(ctx context.Context, appID uint, problem string) {
	var err error
	if problem == "" {
		_, err = customCore.db.ExecContext(ctx, `UPDATE custom_apps SET link_problem = '', link_problem_at = NULL WHERE id = ? AND link_problem <> ''`, appID)
	} else {
		_, err = customCore.db.ExecContext(ctx, `UPDATE custom_apps SET link_problem = ?, link_problem_at = NOW(6) WHERE id = ? AND source_url <> ''`, problem, appID)
	}
	if err != nil {
		customCoreLogError(ctx, "app catalog: note how the app's link did", err, "app_id", appID)
	}
}

type customAddLinkAppRequest struct {
	customAppSettings
}

// customAddLinkAppEndpoint adds an app that has a download link and no file.
func customAddLinkAppEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAddLinkAppRequest)
	user, err := customAppsAuthorize(ctx)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	link := ""
	if req.URL != nil {
		link = strings.TrimSpace(*req.URL)
	}
	if link == "" {
		return customAppResponse{Err: fleet.NewInvalidArgumentError("url", "Enter the vendor's download link, or choose an installer file")}, nil
	}
	info, err := customAppCheckLink(ctx, link)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	app := &customApp{AllGroups: true, GroupIDs: []uint{}, UploadedBy: user.Email, UploadedAt: time.Now()}
	if err := app.useLink(link, info); err != nil {
		return customAppResponse{Err: err}, nil
	}
	if req.Name == nil || strings.TrimSpace(*req.Name) == "" {
		name := info.Name
		if name == "" {
			if u, err := url.Parse(link); err == nil {
				base := path.Base(u.Path)
				name = customCleanText(strings.TrimSuffix(base, path.Ext(base)), customAppNameMaxLen)
				if name == "" || name == "." || name == "/" {
					name = u.Hostname()
				}
			}
		}
		req.Name = &name
	}
	if req.Version == nil || strings.TrimSpace(*req.Version) == "" {
		req.Version = &info.Version
	}
	if err := req.customAppSettings.apply(ctx, app); err != nil {
		return customAppResponse{Err: err}, nil
	}
	ctx = context.WithoutCancel(ctx)
	if err := customAppSave(ctx, app); err != nil {
		return customAppResponse{Err: err}, nil
	}
	app.HasFile = false
	customCoreLogInfo(ctx, "app catalog: app added with a link", "app_id", app.ID, "name", app.Name, "signer", app.URLSigner, "user_email", user.Email)
	customLog(ctx, svc, customLogAppAdded, customLogDetails{"app_id": app.ID, "app_name": app.Name, "platform": app.Platform, "version": app.Version})
	return customAppResponse{App: app}, nil
}

// customDeleteAppFileEndpoint takes the file off an app that also has a link.
func customDeleteAppFileEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*customAppRequest)
	user, err := customAppsAuthorize(ctx)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	unlock, err := customAppCatalogMutex(ctx)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	defer unlock()
	app, err := customAppByID(ctx, req.ID)
	if err != nil {
		return customAppResponse{Err: err}, nil
	}
	switch {
	case app.StoredName == "":
		return customAppResponse{Err: &fleet.ConflictError{Message: "This app has no file on the Fleet server."}}, nil
	case app.SourceURL == "":
		return customAppResponse{Err: &fleet.ConflictError{Message: "This app has no download link: without its file it could not be installed. Give it a link first, or remove the app."}}, nil
	}
	old := app.StoredName
	app.StoredName, app.FileName, app.SHA256, app.Signer, app.Thumbprint, app.FileVersion = "", "", "", "", "", ""
	ctx = context.WithoutCancel(ctx)
	if err := customAppSave(ctx, app); err != nil {
		return customAppResponse{Err: err}, nil
	}
	customAppRemoveFile(ctx, old)
	app.HasFile = false
	customCoreLogInfo(ctx, "app catalog: file removed, the link stays", "app_id", app.ID, "name", app.Name, "user_email", user.Email)
	customLog(ctx, svc, customLogAppFileDeleted, customLogDetails{"app_id": app.ID, "app_name": app.Name, "platform": app.Platform})
	return customAppResponse{App: app}, nil
}
