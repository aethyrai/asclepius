// The one DOM helper. Text from data becomes text nodes only: there is no way from here to
// innerHTML, so a file name or a detail from the scanned tree cannot inject markup.
export function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  if (props) {
    for (const k in props) {
      const v = props[k];
      if (v == null || v === false || k === "html" || k === "style") continue;   // the CSP refuses an inline style
      if (k === "class") e.className = v;
      else if (k === "vars") for (const name in v) e.style.setProperty(name, v[name]);   // CSSOM: allowed by the CSP
      else if (k.slice(0, 2) === "on" && typeof v === "function") e.addEventListener(k.slice(2).toLowerCase(), v);
      else e.setAttribute(k, v);
    }
  }
  for (let kid of kids) {
    for (const c of Array.isArray(kid) ? kid : [kid]) {
      if (c == null || c === false) continue;
      // a DOM node is appended; any other value, also an object from a loaded file, becomes text
      e.appendChild(typeof c === "object" && typeof c.nodeType === "number" ? c : document.createTextNode(String(c)));
    }
  }
  return e;
}

export function frag(...nodes) {
  const f = document.createDocumentFragment();
  for (const n of nodes) if (n) f.appendChild(n);
  return f;
}
