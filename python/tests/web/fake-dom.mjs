// A minimal DOM for rendering the dashboard to text in Node. Test tooling only: it implements the
// calls that the dashboard makes, nothing more.
class Node {
  constructor() { this.childNodes = []; this.parentNode = null; this.nodeType = 1; }
  appendChild(n) {
    // like a browser: only a node can be appended
    if (!(n instanceof Node)) throw new TypeError("Failed to execute 'appendChild': parameter 1 is not of type 'Node'.");
    if (n instanceof Fragment) { for (const c of [...n.childNodes]) this.appendChild(c); n.childNodes = []; return n; }
    if (n.parentNode) n.parentNode.removeChild(n);
    n.parentNode = this; this.childNodes.push(n); return n;
  }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  removeChild(n) { this.childNodes = this.childNodes.filter((c) => c !== n); n.parentNode = null; return n; }
  get textContent() { return this.childNodes.map((c) => c.textContent).join(""); }
  set textContent(v) { this.childNodes = []; if (v !== "" && v != null) this.appendChild(new Text(String(v))); }
}
export class Text extends Node {
  constructor(data) { super(); this.data = data; }
  get textContent() { return this.data; }
  set textContent(v) { this.data = String(v); }
}
export class Fragment extends Node {}
export class Element extends Node {
  constructor(tag) {
    super(); this.tagName = tag.toUpperCase(); this.attributes = {}; this.listeners = {};
    const props = {};
    this.style = { setProperty: (k, v) => { props[k] = String(v); }, getPropertyValue: (k) => props[k] || "" };
    this.dataset = {};
    const self = this;
    this.classList = {
      add: (...c) => { self.className = [...new Set([...self.className.split(" ").filter(Boolean), ...c])].join(" "); },
      remove: (...c) => { self.className = self.className.split(" ").filter((x) => !c.includes(x)).join(" "); },
      contains: (c) => self.className.split(" ").includes(c),
      toggle: (c, on) => { (on ?? !self.classList.contains(c)) ? self.classList.add(c) : self.classList.remove(c); },
    };
  }
  get className() { return this.attributes.class || ""; }
  set className(v) { this.attributes.class = String(v); }
  get id() { return this.attributes.id || ""; }
  set id(v) { this.attributes.id = String(v); }
  setAttribute(k, v) { this.attributes[k] = String(v); }
  getAttribute(k) { return k in this.attributes ? this.attributes[k] : null; }
  removeAttribute(k) { delete this.attributes[k]; }
  // Only for the legacy page's fixed strings: a <br> becomes an element, like el("br"), so the text
  // render is the same for both forms.
  set innerHTML(v) {
    this.childNodes = [];
    String(v).split(/<br\s*\/?>/).forEach((part, i) => {
      if (i) this.appendChild(new Element("br"));
      const t = part.replace(/<[^>]*>/g, "").replace(/&middot;/g, "·").replace(/&amp;/g, "&");
      if (t) this.appendChild(new Text(t));
    });
  }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
  removeEventListener(type, fn) { this.listeners[type] = (this.listeners[type] || []).filter((f) => f !== fn); }
  dispatch(type, ev = {}) { for (const fn of this.listeners[type] || []) fn({ preventDefault() {}, stopPropagation() {}, target: this, currentTarget: this, ...ev }); }
  click() { this.dispatch("click"); }
  focus() {} blur() {} scrollIntoView() {}
  querySelectorAll() { return []; }
  querySelector() { return null; }
  get children() { return this.childNodes.filter((c) => c instanceof Element); }
}
export function walk(node, fn) { fn(node); for (const c of node.childNodes) walk(c, fn); }
export function byClass(root, cls) { const out = []; walk(root, (n) => { if (n instanceof Element && n.className.split(" ").includes(cls)) out.push(n); }); return out; }
export function textLines(root) {
  const out = []; walk(root, (n) => { if (n instanceof Text) { const t = n.data.replace(/\s+/g, " ").trim(); if (t) out.push(t); } });
  return out;
}
export function makeEnv(hash) {
  const body = new Element("body");
  const doc = new Element("#document");
  doc.body = body;
  const byId = {};
  doc.createElement = (t) => new Element(t);
  doc.createTextNode = (t) => new Text(String(t));
  doc.createDocumentFragment = () => new Fragment();
  doc.getElementById = (id) => {
    if (byId[id]) return byId[id];
    let hit = null; walk(body, (n) => { if (!hit && n instanceof Element && n.id === id) hit = n; }); return hit;
  };
  doc.querySelector = () => null;
  doc.querySelectorAll = () => [];
  for (const id of ["app", "dropzone", "file-notice"]) { const e = new Element("div"); e.id = id; body.appendChild(e); byId[id] = e; }
  const win = new Element("#window");
  let current = hash ? "#" + hash : "";
  const location = {
    protocol: "file:", href: "file:///index.html",
    get hash() { return current; },
    // like a browser: a new hash fires hashchange on the window
    set hash(v) { const next = String(v).startsWith("#") ? String(v) : "#" + v; if (next !== current) { current = next; win.dispatch("hashchange"); } },
  };
  const history = { replaceState(_s, _t, h) { current = h; }, pushState(_s, _t, h) { current = h; } };
  Object.assign(win, { document: doc, location, history });
  return { window: win, document: doc, location, history };
}
