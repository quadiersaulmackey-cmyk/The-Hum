// protocol/prepared.json
var prepared_default = [
  "fieldnotes.hum"
];

// protocol/index.ts
var builtins = ["home.hum", "news.hum", "index.hum", "intepra.hum"];
var maxPublishers = 8;
function isPublisherDomain(domain) {
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.hum$/.test(domain) && !/^(con|nul|aux|prn|com[0-9]|lpt[0-9])\./.test(domain) && domain !== "mail.hum" && !builtins.includes(domain);
}
var names = prepared_default;
if (!Array.isArray(names) || names.length > maxPublishers || new Set(names).size !== names.length || !names.every((name) => typeof name === "string" && isPublisherDomain(name))) {
  throw new Error("Invalid publisher content inventory");
}
var localDomains = Object.freeze([...names]);
var domains = Object.freeze([...builtins, ...localDomains]);

// authority/contracts.ts
var services = [...builtins, "mail.hum"];
var lifetime = 60 * 6e4;
var alias = /^[a-z][a-z0-9_-]{2,23}$/;

// publisher-sdk/index.ts
import { extname, join } from "node:path";
var contentTypes = /* @__PURE__ */ new Map([
  [".html", "text/html; charset=utf-8"],
  [".css", "text/css; charset=utf-8"],
  [".js", "text/javascript; charset=utf-8"],
  [".webp", "image/webp"],
  [".woff2", "font/woff2"],
  [".svg", "image/svg+xml"]
]);
var maxAssetBytes = 2 * 1024 * 1024;
function readPublication(names2, read) {
  const routes = /* @__PURE__ */ new Map();
  for (const name of names2) {
    const type = contentTypes.get(extname(name));
    if (!type || !/^[a-z0-9_-]+\.[a-z0-9]+$/.test(name)) {
      throw new Error("Unexpected publisher asset " + name);
    }
    const body = read(name);
    if (body.byteLength > maxAssetBytes) throw new Error("Asset too large");
    const path = name === "index.html" ? "/" : "/" + name.replace(/\.html$/, "");
    routes.set(path, { type, body });
  }
  if (!routes.has("/")) throw new Error("Missing start document");
  return routes;
}

// mail/contracts.ts
var handlePattern = /^[a-z][a-z0-9_-]{2,23}$/;
var maxText = 2e3;
var validSeq = (x) => Number.isSafeInteger(x) && x > 0;
function validAction(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const a = value;
  const size = Object.keys(value).length;
  if (a.type === "inbox") return size === 1;
  if (typeof a.peer !== "string" || !handlePattern.test(a.peer)) return false;
  switch (a.type) {
    case "thread":
      return size === 2 || size === 3 && a.before !== void 0 && validSeq(a.before);
    case "read":
      return size === 3 && validSeq(a.through);
    case "send":
      return size === 4 && typeof a.id === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(a.id) && typeof a.body === "string" && a.body.length <= maxText && !!a.body.trim() && !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(a.body);
    default:
      return false;
  }
}

// gateway/policy.ts
var policy = {
  "Content-Security-Policy": [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self'",
    "connect-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'none'",
    "object-src 'none'",
    "worker-src 'none'"
  ].join("; "),
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), display-capture=(), usb=()",
  "X-Content-Type-Options": "nosniff",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store"
};
export {
  alias,
  builtins,
  lifetime,
  policy,
  readPublication,
  services,
  validAction
};
