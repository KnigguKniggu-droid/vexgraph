// The site opens on the landing page. Links that carry app state (?project= or ?vuln=, from "copy link to
// this" or an older bookmark of the root URL) go straight on to the app, with the same query and hash.
// Any other query (utm_, ref, fbclid and the like) stays on the landing.
if (/[?&](project|vuln)=/.test(location.search)) location.replace("app.html" + location.search + location.hash);
