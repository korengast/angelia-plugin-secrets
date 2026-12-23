// What an agent may send to a signed-in browser, and what it gets back. One allowlist of commands with
// their parameters, and one of events. Anything that is not here is refused or dropped, so a new
// Chrome or Playwright cannot open a way by itself. The list comes from the traffic of Python
// Playwright 1.65 doing ordinary page work; README, "What the agent can and cannot do".
//
// These rules have no state. What belongs to the session (its tabs, its CDP sessions, its download
// folder) is checked in session-proxy.mjs, for the commands with `own` or `download`.

const text = (v) => typeof v === 'string';
const flag = (v) => typeof v === 'boolean';
const number = (v) => typeof v === 'number';
const yes = (v) => v === true;
const obj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const oneOf = (...all) => (v) => all.includes(v);
const only = (spec) => (v) => obj(v) && Object.keys(v).every((k) => Object.hasOwn(spec, k) && spec[k](v[k]));
const listOf = (check) => (v) => Array.isArray(v) && v.every(check);

/** Addresses that the agent may open. Never file:, chrome:, devtools:, view-source:, javascript: or data:. */
export function mayOpen(url) {
  if (!text(url)) return false;
  if (url === 'about:blank') return true;
  try { return /^https?:$/.test(new URL(url).protocol); } catch { return false; }
}

/** Addresses and origins that an open page, frame or worker of a website can have. */
export const isWebContent = (url) => text(url) && (/^(https?|about|data|blob|chrome-error):/.test(url) || ['', ':', '://', 'null'].includes(url));

const TARGET_TYPES = ['page', 'iframe', 'worker', 'service_worker'];
/** Chrome itself then attaches to nothing else: no extension page, no browser, no other kind of target. */
export const TARGET_FILTER = Object.freeze(TARGET_TYPES.map((type) => ({ type })));
/** The second check, because Chrome has service workers of its own (chrome-extension:). */
export const isWebTarget = (t) => TARGET_TYPES.includes(t?.type) && isWebContent(t.url);

const DRAG = only({
  items: listOf(only({ mimeType: text, data: text, title: text, baseURL: text })),
  files: (v) => Array.isArray(v) && v.length === 0, // paths of the login user's files
  dragOperationsMask: number,
});

/**
 * at: 'browser' (the connection itself), 'page' (a tab, frame or worker) or 'both'.
 * params: the allowed names, each with its check. drop: names that Playwright sends and that are taken out.
 * own: the parameter that has to name something of this session. set: values that the proxy puts in.
 * @type {Record<string, { at: string, params?: Record<string, (v: any) => boolean>, drop?: string[], own?: 'targetId' | 'sessionId', set?: object, download?: boolean }>}
 */
export const COMMANDS = Object.freeze({
  'Browser.getVersion': { at: 'browser' },
  'Browser.setDownloadBehavior': { at: 'browser', params: { behavior: oneOf('allowAndName', 'deny'), eventsEnabled: flag }, drop: ['downloadPath'], set: { eventsEnabled: true }, download: true },
  'Target.setAutoAttach': { at: 'both', params: { autoAttach: flag, waitForDebuggerOnStart: flag, flatten: yes }, set: { flatten: true, filter: TARGET_FILTER } },
  'Target.getTargetInfo': { at: 'browser', params: { targetId: text }, own: 'targetId' },
  'Target.createTarget': { at: 'browser', params: { url: mayOpen } },
  'Target.closeTarget': { at: 'browser', params: { targetId: text }, own: 'targetId' },
  'Target.detachFromTarget': { at: 'both', params: { sessionId: text }, own: 'sessionId' },

  'Page.enable': { at: 'page' },
  'Page.getFrameTree': { at: 'page' },
  'Page.setLifecycleEventsEnabled': { at: 'page', params: { enabled: flag } },
  'Page.createIsolatedWorld': { at: 'page', params: { frameId: text, worldName: text }, drop: ['grantUniveralAccess'] }, // (Chrome's spelling) no way around the same-origin rule
  'Page.addScriptToEvaluateOnNewDocument': { at: 'page', params: { source: text, worldName: text, runImmediately: flag } },
  'Page.removeScriptToEvaluateOnNewDocument': { at: 'page', params: { identifier: text } },
  'Page.navigate': { at: 'page', params: { url: mayOpen, frameId: text, referrer: (v) => v === '' || mayOpen(v), referrerPolicy: text } },
  'Page.reload': { at: 'page' },
  'Page.getNavigationHistory': { at: 'page' },
  'Page.navigateToHistoryEntry': { at: 'page', params: { entryId: number } },
  'Page.close': { at: 'page' },
  'Page.bringToFront': { at: 'page' },
  'Page.getLayoutMetrics': { at: 'page' },
  'Page.captureScreenshot': {
    at: 'page',
    params: { format: oneOf('png', 'jpeg', 'webp'), quality: number, captureBeyondViewport: flag, clip: only({ x: number, y: number, width: number, height: number, scale: number }) },
  },
  'Page.handleJavaScriptDialog': { at: 'page', params: { accept: flag, promptText: text } },
  'Page.setInterceptFileChooserDialog': { at: 'page', params: { enabled: flag } },
  'Page.setFontFamilies': { at: 'page', params: { fontFamilies: obj, forScripts: Array.isArray } },

  'Runtime.enable': { at: 'page' },
  'Runtime.runIfWaitingForDebugger': { at: 'page' },
  'Runtime.evaluate': { at: 'page', params: { expression: text, contextId: number, returnByValue: flag, awaitPromise: flag, userGesture: flag } },
  'Runtime.callFunctionOn': {
    at: 'page',
    params: { functionDeclaration: text, objectId: text, executionContextId: number, arguments: Array.isArray, returnByValue: flag, awaitPromise: flag, userGesture: flag },
  },
  'Runtime.getProperties': { at: 'page', params: { objectId: text, ownProperties: flag } },
  'Runtime.releaseObject': { at: 'page', params: { objectId: text } },
  'Runtime.addBinding': { at: 'page', params: { name: text } },

  'DOM.describeNode': { at: 'page', params: { objectId: text } },
  'DOM.resolveNode': { at: 'page', params: { backendNodeId: number, executionContextId: number } },
  'DOM.getBoxModel': { at: 'page', params: { objectId: text } },
  'DOM.getContentQuads': { at: 'page', params: { objectId: text } },
  'DOM.getFrameOwner': { at: 'page', params: { frameId: text } },
  'DOM.scrollIntoViewIfNeeded': { at: 'page', params: { objectId: text, rect: only({ x: number, y: number, width: number, height: number }) } },

  'Input.dispatchMouseEvent': {
    at: 'page',
    params: { type: text, x: number, y: number, button: text, buttons: number, modifiers: number, clickCount: number, force: number, deltaX: number, deltaY: number },
  },
  'Input.dispatchKeyEvent': {
    at: 'page',
    params: {
      type: text, modifiers: number, windowsVirtualKeyCode: number, code: text, commands: listOf(text), key: text, text, unmodifiedText: text,
      autoRepeat: flag, location: number, isKeypad: flag,
    },
  },
  'Input.insertText': { at: 'page', params: { text } },
  'Input.setInterceptDrags': { at: 'page', params: { enabled: flag } },
  'Input.dispatchDragEvent': { at: 'page', params: { type: text, x: number, y: number, modifiers: number, data: DRAG } },

  'Network.enable': { at: 'page' },
  'Network.getResponseBody': { at: 'page', params: { requestId: text } }, // of a request that this CDP session saw
  'Log.enable': { at: 'page' },
  'Inspector.enable': { at: 'page' },
  'Emulation.setFocusEmulationEnabled': { at: 'page', params: { enabled: flag } },
  'Emulation.setEmulatedMedia': { at: 'page', params: { media: text, features: listOf(only({ name: text, value: text })) } },
  'Emulation.setDeviceMetricsOverride': {
    at: 'page',
    params: {
      mobile: flag, width: number, height: number, screenWidth: number, screenHeight: number, deviceScaleFactor: number,
      screenOrientation: only({ angle: number, type: text }), dontSetVisibleSize: flag,
    },
  },
  'Emulation.setUserAgentOverride': { at: 'page', params: { userAgent: oneOf('') } }, // Playwright sends this "no change" to each service worker
});

/**
 * One command of the agent: { rule, params } when it is allowed, else { refused: why }.
 * @param {string} method @param {any} params @param {'browser' | 'page'} at
 * @returns {{ rule?: any, params?: any, refused?: string }}
 */
export function checkCommand(method, params, at) {
  const rule = Object.hasOwn(COMMANDS, method) ? COMMANDS[method] : null;
  if (!rule) return { refused: 'this command is not allowed' };
  if (rule.at !== 'both' && rule.at !== at) return { refused: `only for a ${rule.at} session` };
  if (params !== undefined && !obj(params)) return { refused: 'wrong parameters' };
  const out = {};
  for (const [k, v] of Object.entries(params ?? {})) {
    if (rule.drop?.includes(k)) continue;
    if (!rule.params || !Object.hasOwn(rule.params, k)) return { refused: 'one of its parameters is not allowed' };
    if (!rule.params[k](v)) return { refused: `this value of "${k}" is not allowed` };
    out[k] = v;
  }
  return { rule, params: { ...out, ...rule.set } };
}

const pick = (...keys) => (p) => Object.fromEntries(keys.filter((k) => p[k] !== undefined).map((k) => [k, p[k]]));
/** Like pick, and each function in `inner` makes its field. */
const shape = (keys, inner) => (p) => {
  const out = pick(...keys, ...Object.keys(inner))(p);
  for (const [k, f] of Object.entries(inner)) if (obj(out[k])) out[k] = f(out[k]);
  return out;
};
// Network events carry cookies that page scripts cannot read. The agent uses the session; it does not get
// a copy. So these events have only the fields that Playwright reads, and no cookie header.
const COOKIE_HEADER = /^(set-)?cookie2?$/i;
const headers = (h) => Object.fromEntries(Object.entries(h).filter(([k]) => !COOKIE_HEADER.test(k)));
const response = shape(['status', 'statusText', 'timing', 'protocol', 'remoteIPAddress', 'remotePort', 'fromServiceWorker'], {
  headers, securityDetails: pick('protocol', 'subjectName', 'issuer', 'validFrom', 'validTo'),
});
const same = (p) => p;
/** The events that Playwright listens to, each with the function that makes what the agent gets. */
export const EVENTS = Object.freeze({
  'Target.attachedToTarget': same,
  'Target.detachedFromTarget': same,
  'Browser.downloadWillBegin': pick('frameId', 'guid', 'url', 'suggestedFilename'),
  'Browser.downloadProgress': pick('guid', 'totalBytes', 'receivedBytes', 'state'), // not the path on this server
  ...Object.fromEntries([
    'Page.frameAttached', 'Page.frameDetached', 'Page.frameNavigated', 'Page.frameRequestedNavigation', 'Page.navigatedWithinDocument',
    'Page.lifecycleEvent', 'Page.windowOpen', 'Page.fileChooserOpened', 'Page.javascriptDialogOpening', 'Page.javascriptDialogClosed',
    'Runtime.executionContextCreated', 'Runtime.executionContextDestroyed', 'Runtime.executionContextsCleared',
    'Runtime.bindingCalled', 'Runtime.consoleAPICalled', 'Runtime.exceptionThrown', 'Log.entryAdded',
    'Inspector.targetCrashed', 'Inspector.workerScriptLoaded', 'Inspector.targetReloadedAfterCrash', 'Input.dragIntercepted',
    'Network.requestServedFromCache', 'Network.loadingFinished', 'Network.loadingFailed',
    'Network.webSocketCreated', 'Network.webSocketFrameSent', 'Network.webSocketFrameReceived', 'Network.webSocketClosed', 'Network.webSocketFrameError',
  ].map((m) => [m, same])),
  'Network.requestWillBeSent': shape(['requestId', 'loaderId', 'timestamp', 'wallTime', 'type', 'frameId', 'redirectHasExtraInfo'], {
    request: shape(['url', 'method', 'postDataEntries'], { headers }), initiator: pick('type'), redirectResponse: response,
  }),
  'Network.requestWillBeSentExtraInfo': shape(['requestId'], { headers }),
  'Network.responseReceived': shape(['requestId', 'loaderId', 'timestamp', 'type', 'frameId', 'hasExtraInfo'], { response }),
  'Network.responseReceivedExtraInfo': shape(['requestId', 'statusCode'], { headers }),
  'Network.webSocketWillSendHandshakeRequest': shape(['requestId', 'timestamp', 'wallTime'], { request: shape([], { headers }) }),
  'Network.webSocketHandshakeResponseReceived': shape(['requestId', 'timestamp'], { response: shape(['status', 'statusText'], { headers }) }),
});

/** What the agent gets of a result. Runtime.getProperties also has the closures of a function: nobody needs these. */
export const cleanResult = (method, r) => (method === 'Runtime.getProperties' ? pick('result', 'exceptionDetails')(r) : r);

/** Does this event of the browser say that a tab shows something that is not a website? It never should. */
export const leftTheWeb = (method, p) => ['Target.targetCreated', 'Target.targetInfoChanged'].includes(method)
  && p.targetInfo.type === 'page' && !isWebContent(p.targetInfo.url);
