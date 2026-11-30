# Branding images

CUSTOM: branding. Kept here and not under `assets/`, because `make generate` deletes
every uncommitted file in `assets/`.

- `favicon.png` (256x256, transparent): the browser tab icon, and the company mark for any
  later use. `frontend/templates/react.ejs` requires it, so webpack emits it into `assets/`
  with a content hash on every build.

Keep the file larger than 8 KB. Webpack inlines smaller images into the page as `data:`
URLs, and the template prefixes the URL with Fleet's URL prefix, which would break an
inlined image whenever a prefix is configured.
