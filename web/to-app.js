// The site opens on the landing page. Links that carry app state (?project=, ?vuln=, from "copy link to
// this" or an older bookmark of the root URL) go straight on to the app, with the same query and hash.
if (location.search.length > 1) location.replace("app.html" + location.search + location.hash);
