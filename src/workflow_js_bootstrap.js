(() => {
  const send = globalThis.__workflowSend;
  const read = globalThis.__workflowRead;
  delete globalThis.__workflowSend;
  delete globalThis.__workflowRead;
  let nextId = 1;
  const pending = new Map();
  let done = false;
  const encode = value => {
    const result = JSON.stringify(value);
    if (result === undefined) return 'null';
    return result;
  };
  // The copies a value is taken through across the workflow boundary
  // (`l`, 2.1.337 @323215714), walked without recursing. What the script
  // hands agent() and workflow() (`Nxo`'s intake, @323210901) nests at most
  // 100000 levels; what a console line shows and the run's value
  // (`x()`'s `sanitize`) at most 28000 (@323190778). A list holds at most
  // 4096 items (`n_`), functions and `__proto__` keys are left out, and a
  // value met twice is copied once.
  const LIST_CAP = 4096;
  const capErrors = new WeakSet();
  const capErr = message => {
    const error = new Error(message);
    capErrors.add(error);
    return error;
  };
  const isArray = Array.isArray, keysOf = Object.keys, defineProperty = Object.defineProperty;
  const isSafeInteger = Number.isSafeInteger, getOwnDescriptor = Object.getOwnPropertyDescriptor;
  const isError = typeof Error.isError === 'function' ? Error.isError : null;
  const Weak = WeakMap;
  // `lost`: a read that threw is left out, unless it was a cap or the stack
  // ran out.
  const lost = e => {
    let cap = false;
    try { cap = capErrors.has(e); } catch (_) {}
    if (cap) throw e;
    if (isError !== null && isError(e)) {
      const said = getOwnDescriptor(e, 'message');
      if (said !== undefined && (said.value === 'Maximum call stack size exceeded.' || said.value === 'Maximum call stack size exceeded')) {
        throw capErr('the stack ran out while copying a value across the VM boundary');
      }
    }
  };
  const checkedLength = v => {
    let len;
    try { len = v.length; } catch (e) {
      lost(e);
      throw new Error('unable to read array length across the workflow VM boundary');
    }
    if (typeof len !== 'number' || !isSafeInteger(len)) throw capErr('array length is not a safe integer across the workflow VM boundary');
    if (len > LIST_CAP) throw capErr('array length ' + len + ' exceeds the maximum of ' + LIST_CAP + ' supported across the workflow VM boundary');
    return len;
  };
  const copier = (levels, listSeenFirst) => rootVal => {
    if (typeof rootVal === 'function') return undefined;
    if (rootVal === null || typeof rootVal !== 'object') return rootVal;
    const seen = new Weak();
    let childKeys = null, childLength = 0;
    const make = (v, depth) => {
      if (depth > levels) throw capErr('nesting deeper than ' + levels + ' levels is not supported');
      if (isArray(v)) {
        let out;
        if (listSeenFirst) { out = []; seen.set(v, out); }
        const len = checkedLength(v);
        if (!listSeenFirst) { out = []; seen.set(v, out); }
        childKeys = null; childLength = len;
        return out;
      }
      const out = {}; seen.set(v, out);
      childLength = 0;
      let ks;
      try { ks = keysOf(v); } catch (e) { lost(e); return out; }
      childKeys = ks; childLength = ks.length;
      return out;
    };
    const root = make(rootVal, 1);
    let src = rootVal, out = root, keys = childKeys, len = childLength, i = 0, depth = 1;
    let own = null, below = null;
    for (;;) {
      if (i >= len) {
        if (below === null) return root;
        own = below; below = own.below;
        src = own.src; out = own.out; keys = own.keys; len = own.len; i = own.i; depth = own.depth;
        continue;
      }
      const at = i++;
      let down = null, made;
      if (keys === null) {
        try {
          const vi = src[at];
          if (vi === null || typeof vi !== 'object') { out[at] = typeof vi === 'function' ? undefined : vi; continue; }
          const hit = seen.get(vi);
          if (hit !== undefined) { out[at] = hit; continue; }
          made = out[at] = make(vi, depth + 1);
          down = vi;
        } catch (e) { lost(e); out[at] = undefined; continue; }
      } else {
        const k = keys[at];
        if (k === '__proto__') continue;
        try {
          const vk = src[k];
          if (typeof vk === 'function') continue;
          made = vk;
          if (vk !== null && typeof vk === 'object') {
            const hit = seen.get(vk);
            if (hit !== undefined) made = hit;
            else { made = make(vk, depth + 1); down = vk; }
          }
          defineProperty(out, k, {value: made, writable: true, enumerable: true, configurable: true});
        } catch (e) { lost(e); continue; }
      }
      if (down === null || childLength === 0) continue;
      if (own === null) own = {src, out, keys, len, i, depth, below};
      else own.i = i;
      below = own; own = null;
      src = down; out = made; keys = childKeys; len = childLength; i = 0; depth = depth + 1;
    }
  };
  const intake = copier(100000, false);
  const sanitize = copier(28000, true);
  function request(operation, values) {
    while (values.length > 1 && values[values.length - 1] === undefined) values.pop();
    let message;
    try {
      message = encode({type: 'call', id: nextId, operation, args: values.map(intake)});
    } catch (error) {
      return Promise.reject(error);
    }
    const id = nextId++;
    send(message);
    return new Promise((resolve, reject) => pending.set(id, {resolve, reject}));
  }
  function pump() {
    const text = read();
    if (text === null) throw new Error('workflow host disconnected');
    const message = JSON.parse(text);
    const entry = pending.get(message.id);
    if (!entry) throw new Error('unexpected workflow host response');
    pending.delete(message.id);
    if (message.ok) entry.resolve(message.value);
    else entry.reject(new Error(message.error));
  }
  function sync(operation, values) {
    const id = nextId++;
    send(encode({type: 'call', id, operation, args: values}));
    for (;;) {
      const text = read();
      if (text === null) throw new Error('workflow host disconnected');
      const message = JSON.parse(text);
      if (message.id === id) {
        if (!message.ok) throw new Error(message.error);
        return message.value;
      }
      const entry = pending.get(message.id);
      if (!entry) throw new Error('unexpected workflow host response');
      pending.delete(message.id);
      if (message.ok) entry.resolve(message.value);
      else entry.reject(new Error(message.error));
    }
  }
  const setup = JSON.parse(read());
  // The body is compiled natively as `workflow.js`. A check compiles it as an
  // async function body. A run defines the reference's launch wrapper around
  // it, verbatim from the body's line on: the async arrow the reference runs
  // (no `arguments`, lexical `this`), the body from line 2, and the closing
  // line with the reference's async-iterator adapter, so every frame names
  // the reference's line and column. A syntax error comes back as the
  // exception object.
  const define = globalThis.__workflowDefine;
  delete globalThis.__workflowDefine;
  Object.defineProperty(globalThis, '__wRg$resolve', {value: Promise.resolve.bind(Promise), writable: false, enumerable: false, configurable: false});
  // The reference's engine has explicit resource management and this
  // system's does not: the well-known symbols, `SuppressedError` and the
  // disposable stacks are provided, and the lowered `using` blocks call the
  // helpers below, which word their errors as the reference's engine does.
  const hidden = (target, name, value) => Object.defineProperty(target, name, {value, writable: true, enumerable: false, configurable: true});
  const fixed = (target, name, value) => Object.defineProperty(target, name, {value, writable: false, enumerable: false, configurable: false});
  if (typeof Symbol.dispose !== 'symbol') fixed(Symbol, 'dispose', Symbol('Symbol.dispose'));
  if (typeof Symbol.asyncDispose !== 'symbol') fixed(Symbol, 'asyncDispose', Symbol('Symbol.asyncDispose'));
  if (typeof globalThis.SuppressedError !== 'function') {
    const SuppressedError = function SuppressedError(error, suppressed, message) {
      if (!new.target) return new SuppressedError(error, suppressed, message);
      const result = Object.create(new.target.prototype);
      hidden(result, 'error', error);
      hidden(result, 'suppressed', suppressed);
      if (message !== undefined) hidden(result, 'message', String(message));
      Error.captureStackTrace(result, SuppressedError);
      // The reference's vm reports 0 for both.
      hidden(result, 'line', 0);
      hidden(result, 'column', 0);
      return result;
    };
    SuppressedError.prototype = Object.create(Error.prototype);
    hidden(SuppressedError.prototype, 'constructor', SuppressedError);
    hidden(SuppressedError.prototype, 'name', 'SuppressedError');
    hidden(SuppressedError.prototype, 'message', '');
    Object.setPrototypeOf(SuppressedError, Error);
    hidden(globalThis, 'SuppressedError', SuppressedError);
  }
  const disposeMethod = (value, symbol) => {
    if (typeof value !== 'object' && typeof value !== 'function') throw new TypeError('Disposable value must be an object, null, or undefined');
    const method = value[symbol];
    if (method === undefined || method === null) throw new TypeError(symbol === Symbol.dispose ? '@@dispose must not be undefined or null' : '@@asyncDispose must not be undefined or null');
    if (typeof method !== 'function') throw new TypeError(symbol === Symbol.dispose ? '@@dispose must be callable' : '@@asyncDispose must be callable');
    return method;
  };
  // Runs disposers last first; a failure replaces the pending error and
  // suppresses it.
  const disposeAll = (disposers, state) => {
    for (let index = disposers.length - 1; index >= 0; index--) {
      try { disposers[index](); } catch (error) {
        state.error = state.failed ? new globalThis.SuppressedError(error, state.error) : error;
        state.failed = true;
      }
    }
  };
  if (typeof globalThis.DisposableStack !== 'function') {
    class DisposableStack {
      #disposers = [];
      #disposed = false;
      get disposed() { return this.#disposed; }
      #open(method) { if (this.#disposed) throw new ReferenceError(`DisposableStack.prototype.${method} requires that |this| be a pending DisposableStack object`); }
      use(value) {
        this.#open('use');
        if (value !== null && value !== undefined) { const method = disposeMethod(value, Symbol.dispose); this.#disposers.push(() => Reflect.apply(method, value, [])); }
        return value;
      }
      adopt(value, onDispose) {
        this.#open('adopt');
        if (typeof onDispose !== 'function') throw new TypeError('DisposableStack.prototype.adopt requires that onDispose argument be a callable');
        this.#disposers.push(() => onDispose(value));
        return value;
      }
      defer(onDispose) {
        this.#open('defer');
        if (typeof onDispose !== 'function') throw new TypeError('DisposableStack.prototype.defer requires that onDispose argument be a callable');
        this.#disposers.push(() => onDispose());
      }
      move() {
        this.#open('move');
        const next = new DisposableStack();
        next.#disposers = this.#disposers;
        this.#disposers = [];
        this.#disposed = true;
        return next;
      }
      dispose() {
        if (this.#disposed) return;
        this.#disposed = true;
        const state = {error: undefined, failed: false};
        const disposers = this.#disposers;
        this.#disposers = [];
        disposeAll(disposers, state);
        if (state.failed) throw state.error;
      }
      [Symbol.dispose]() { this.dispose(); }
    }
    hidden(DisposableStack.prototype, Symbol.toStringTag, 'DisposableStack');
    hidden(globalThis, 'DisposableStack', DisposableStack);
  }
  if (typeof globalThis.AsyncDisposableStack !== 'function') {
    class AsyncDisposableStack {
      #disposers = [];
      #disposed = false;
      get disposed() { return this.#disposed; }
      #open(method) { if (this.#disposed) throw new ReferenceError(`AsyncDisposableStack.prototype.${method} requires that |this| be a pending AsyncDisposableStack object`); }
      use(value) {
        this.#open('use');
        if (value !== null && value !== undefined) {
          let method;
          try { method = disposeMethod(value, Symbol.asyncDispose); } catch (error) { if (value[Symbol.asyncDispose] !== undefined && value[Symbol.asyncDispose] !== null) throw error; method = disposeMethod(value, Symbol.dispose); }
          this.#disposers.push(() => Reflect.apply(method, value, []));
        }
        return value;
      }
      adopt(value, onDispose) {
        this.#open('adopt');
        if (typeof onDispose !== 'function') throw new TypeError('AsyncDisposableStack.prototype.adopt requires that onDisposeAsync argument be a callable');
        this.#disposers.push(() => onDispose(value));
        return value;
      }
      defer(onDispose) {
        this.#open('defer');
        if (typeof onDispose !== 'function') throw new TypeError('AsyncDisposableStack.prototype.defer requires that onDisposeAsync argument be a callable');
        this.#disposers.push(() => onDispose());
      }
      move() {
        this.#open('move');
        const next = new AsyncDisposableStack();
        next.#disposers = this.#disposers;
        this.#disposers = [];
        this.#disposed = true;
        return next;
      }
      async disposeAsync() {
        if (this.#disposed) return;
        this.#disposed = true;
        const state = {error: undefined, failed: false};
        const disposers = this.#disposers;
        this.#disposers = [];
        for (let index = disposers.length - 1; index >= 0; index--) {
          try { await disposers[index](); } catch (error) {
            state.error = state.failed ? new globalThis.SuppressedError(error, state.error) : error;
            state.failed = true;
          }
        }
        if (state.failed) throw state.error;
      }
      [Symbol.asyncDispose]() { return this.disposeAsync(); }
    }
    hidden(AsyncDisposableStack.prototype, Symbol.toStringTag, 'AsyncDisposableStack');
    hidden(globalThis, 'AsyncDisposableStack', AsyncDisposableStack);
  }
  // A lowered `using` block: `__wRg$ue()` opens its resources, `__wRg$ua`
  // adds one as its declaration runs, `__wRg$uc` records the block's error
  // and `__wRg$ud` disposes on the way out. `Reflect.apply` (taken before the
  // script runs) adds no frame between the resource's method and the block.
  const apply = Reflect.apply;
  fixed(globalThis, '__wRg$ue', () => ({resources: [], error: undefined, failed: false}));
  fixed(globalThis, '__wRg$ua', (state, value) => {
    if (value !== null && value !== undefined) {
      const method = disposeMethod(value, Symbol.dispose);
      state.resources[state.resources.length] = () => apply(method, value, []);
    }
    return value;
  });
  fixed(globalThis, '__wRg$uc', (state, error) => { state.error = error; state.failed = true; });
  fixed(globalThis, '__wRg$ud', state => {
    const resources = state.resources;
    state.resources = [];
    disposeAll(resources, state);
    if (state.failed) throw state.error;
  });
  const closing = "})(__wRg$it => ({[Symbol.asyncIterator](){const __wRg$ai = __wRg$it[Symbol.asyncIterator];if (__wRg$ai != null && typeof __wRg$ai !== 'function') throw new TypeError('@@asyncIterator is not a function');"
    + "const __wRg$i = __wRg$ai != null ? __wRg$ai.call(__wRg$it) : __wRg$it[Symbol.iterator]();if (__wRg$i === null || (typeof __wRg$i !== 'object' && typeof __wRg$i !== 'function')) throw new TypeError('Iterator is not an object');"
    + "const __wRg$nxt = __wRg$i.next;if (typeof __wRg$nxt !== 'function') throw new TypeError('Iterator.next is not a function');const __wRg$ret = __wRg$i.return;const __wRg$thr = __wRg$i.throw;"
    + "const __wRg$w = s => __wRg$(s).then(s => { if (s === null || (typeof s !== 'object' && typeof s !== 'function')) throw new TypeError('Iterator result is not an object'); const done = s.done; return __wRg$(s.value).then(value => ({value, done})) });"
    + "return {next:v=>__wRg$w(__wRg$nxt.call(__wRg$i,v)),return:v=>__wRg$w(typeof __wRg$ret==='function'?__wRg$ret.call(__wRg$i,v):{value:v,done:true}),"
    + "throw:e=>typeof __wRg$thr==='function'?__wRg$w(__wRg$thr.call(__wRg$i,e)):__wRg$(typeof __wRg$ret==='function'?__wRg$ret.call(__wRg$i):undefined).then(()=>{throw new TypeError('The iterator does not provide a throw method')})}}})))(__wRg$resolve))()";
  const syntax = setup.check
    ? define(`async function _check() {'use strict';\n${setup.source}\n}`)
    : define(`globalThis.__workflowMain = () => ((__wRg$ => ((__wRg$a) => async () => {'use strict';\n${setup.source}\n${closing};`);
  if (syntax !== undefined || setup.check) {
    const report = syntax === undefined ? {type: 'checked'} : {
      type: 'syntax',
      message: String(syntax && syntax.message !== undefined ? syntax.message : syntax),
    };
    send(encode(report));
    globalThis.__workflowPump = () => true;
    return;
  }
  const main = globalThis.__workflowMain;
  delete globalThis.__workflowMain;
  // The reference's determinism shim, verbatim apart from layout: its
  // messages, `now`/`random` function names, the shared `now` on both
  // constructors and the frozen original.
  const NOW_ERR = 'Date.now() / new Date() are unavailable in workflow scripts (breaks resume). Stamp results after the workflow returns, or pass timestamps via args.';
  const RANDOM_ERR = 'Math.random() is unavailable in workflow scripts (breaks resume). For N independent samples, include the index in the agent label or prompt.';
  Math.random = function random() { throw new Error(RANDOM_ERR) };
  const RealDate = Date;
  RealDate.now = function now() { throw new Error(NOW_ERR) };
  function ShimDate(...a) {
    if (!new.target) throw new Error(NOW_ERR);
    if (a.length === 0) throw new Error(NOW_ERR);
    return Reflect.construct(RealDate, a, new.target);
  }
  ShimDate.now = RealDate.now;
  ShimDate.parse = RealDate.parse;
  ShimDate.UTC = RealDate.UTC;
  ShimDate.prototype = RealDate.prototype;
  RealDate.prototype.constructor = ShimDate;
  Object.freeze(RealDate);
  globalThis.Date = ShimDate;
  if (typeof Intl !== 'undefined' && Intl.DateTimeFormat) {
    const descriptor = Object.getOwnPropertyDescriptor(Intl.DateTimeFormat.prototype, 'format');
    const getFormat = descriptor.get;
    Object.defineProperty(Intl.DateTimeFormat.prototype, 'format', {
      configurable: descriptor.configurable,
      enumerable: descriptor.enumerable,
      get() {
        const format = getFormat.call(this);
        return value => {
          if (value === undefined) throw new Error('current time is unavailable in workflows');
          return format(value);
        };
      },
    });
    const formatToParts = Intl.DateTimeFormat.prototype.formatToParts;
    Intl.DateTimeFormat.prototype.formatToParts = function(value) {
      if (value === undefined) throw new Error('current time is unavailable in workflows');
      return formatToParts.call(this, value);
    };
  }
  if (typeof Temporal !== 'undefined') {
    Object.defineProperty(Temporal, 'Now', {value: undefined, configurable: false, writable: false});
  }
  globalThis.args = setup.hasArgs ? setup.args : undefined;
  globalThis.agent = (...values) => request('agent', values);
  globalThis.workflow = (...values) => request('workflow', values);
  globalThis.phase = (...values) => { sync('phase', values); };
  // `log` takes one value and shows a string as it is, any other value
  // that is not an object as its string form, else `[object]` or
  // `[function]` (`n7t`, 2.1.337 @323213166).
  globalThis.log = value => {
    sync('log', [value == null || (typeof value !== 'object' && typeof value !== 'function') ? String(value) : `[${typeof value}]`]);
  };
  // `console` (`Qr` @362283974): each value as JSON, an object through the
  // console copy; one JSON cannot show (`{}`, none) falls back to its string
  // form unless that is `[object Object]`; error and warn lines are marked.
  const text = values => values.map(value => {
    if (typeof value === 'string') return value;
    if (value === null || (typeof value !== 'object' && typeof value !== 'function')) {
      try { return JSON.stringify(value); } catch (_) { return `[${typeof value}]`; }
    }
    let shown;
    try {
      const json = JSON.stringify(sanitize(value));
      if (json !== undefined && json !== '{}') return json;
      shown = json ?? `[${typeof value}]`;
    } catch (error) {
      let capped = false;
      try {
        const message = getOwnDescriptor(error, 'message')?.value;
        capped = typeof message === 'string' && message.includes('exceeds the maximum');
      } catch (_) {}
      return capped ? `[${typeof value}: array exceeds the ${LIST_CAP}-element logging cap]` : `[${typeof value}]`;
    }
    let string;
    try { string = String(value); } catch (_) { string = '<unprintable>'; }
    return string === '[object Object]' || string === '<unprintable>' ? shown : string;
  }).join(' ');
  const consoleLine = mark => (...values) => { sync('log', [mark + text(values)]); };
  globalThis.console = Object.freeze({log: consoleLine(''), info: consoleLine(''), debug: consoleLine(''), error: consoleLine('[error] '), warn: consoleLine('[warn] ')});
  // Timers wait on the host, so a sleeping script holds no CPU.
  let nextTimer = 1;
  const clearedTimers = new Set();
  globalThis.setTimeout = (callback, delay, ...rest) => {
    const id = nextTimer++;
    const ms = Math.max(0, Number(delay) || 0);
    request('sleep', [ms]).then(() => {
      if (clearedTimers.delete(id) || typeof callback !== 'function') return;
      callback(...rest);
    }, () => {});
    return id;
  };
  globalThis.clearTimeout = id => { clearedTimers.add(id); };
  globalThis.budget = Object.freeze({
    total: setup.budgetTotal,
    spent: () => sync('spent', []),
    remaining: () => setup.budgetTotal === null ? Infinity : Math.max(0, setup.budgetTotal - sync('spent', [])),
  });
  globalThis.parallel = async tasks => {
    if (!Array.isArray(tasks)) throw new TypeError('parallel() expects an array of functions');
    for (const task of tasks) {
      if (typeof task !== 'function') throw new TypeError('parallel() expects an array of functions, not promises. Wrap each call: () => agent(...)');
    }
    if (tasks.length > 4096) throw new Error('parallel expects an array of at most 4096 tasks');
    return Promise.all(tasks.map(async (task, index) => {
      try { return await task(); } catch (error) { failed('parallel', index, error); return null; }
    }));
  };
  globalThis.pipeline = async (items, ...stages) => {
    if (!Array.isArray(items) || items.length > 4096) throw new Error('pipeline expects an array of at most 4096 items');
    return Promise.all(items.map(async (item, index) => {
      try {
        let value = item;
        for (const stage of stages) value = await stage(value, item, index);
        return value;
      } catch (error) { failed('pipeline', index, error); return null; }
    }));
  };
  // A task that failed inside parallel() or pipeline() resolves to null; the
  // host lists it under the result, as `parallel[1] failed: <message>`.
  function failed(kind, index, error) {
    let message;
    try { message = error instanceof Error ? error.message : String(error); } catch (_) { message = 'unknown error'; }
    sync('failure', [`${kind}[${index}] failed: ${message}`]);
  }
  const AsyncFunction = Object.getPrototypeOf(async function() {}).constructor;
  // No code from strings: eval and every function constructor refuse.
  const refuse = function() { throw new EvalError('Code generation from strings disallowed for this context'); };
  refuse.prototype = Function.prototype;
  for (const prototype of [Function.prototype, AsyncFunction.prototype, Object.getPrototypeOf(function*() {}), Object.getPrototypeOf(async function*() {})]) {
    Object.defineProperty(prototype, 'constructor', {value: refuse, writable: false, configurable: false});
  }
  globalThis.eval = refuse;
  globalThis.Function = refuse;
  // The reference reports a failure as `name: message` and at most five
  // `    at …` frames of the error's stack (each cut to 500 characters). Its
  // stack is Bun's: script frames and native frames between them, then
  // either Bun's own frames below the wrapper's call (thrown before the body
  // first awaited) or the frame that awaited the body. JavaScriptCore frames
  // (`name@workflow.js:2:7`) are rewritten into that form; frames of this
  // bootstrap are dropped. A frame on a body line outside every function and
  // class of the body is the body's own. JavaScriptCore points a `new X(...)`
  // frame at its parenthesis where the reference points at `new`, so such
  // columns move back to the keyword, and the frame it called is Bun's
  // `new X`; Bun words an unresolved name as Node does. Frames in text the
  // `using` lowering added, or after it on a line, are moved to where the
  // reference reports them, and a frame in a `[Symbol.x]` method gets the name
  // the reference's engine gives it.
  const bodyLines = setup.source.split(/\r\n|[\n\r\u2028\u2029]/);
  const closingLine = bodyLines.length + 2;
  const functions = setup.functions || [];
  const lowered = setup.lowered || [];
  const tails = setup.tails || [];
  const within = ([startLine, startColumn, endLine, endColumn], line, column) =>
    (line > startLine || line === startLine && column >= startColumn) && (line < endLine || line === endLine && column <= endColumn);
  const inBody = (line, column) => line > 1 && line < closingLine && !functions.some(([range]) => within(range, line, column));
  const methodName = (line, column) => {
    let best = null;
    for (const [range, name] of functions) {
      if (within(range, line, column) && (!best || range[0] > best[0][0] || range[0] === best[0][0] && range[1] > best[0][1])) best = [range, name];
    }
    return best && best[1];
  };
  const reference = (line, column) => {
    let shift = 0;
    for (const [spanLine, first, last, targetLine, targetColumn] of lowered) {
      if (spanLine !== line) continue;
      if (column >= first && column <= last) return targetLine ? [targetLine, targetColumn] : [line, first - shift];
      if (last < column) shift += last - first + 1;
    }
    return [line, column - shift];
  };
  const header = error => {
    let name = 'Error';
    let message = '';
    try { const value = error?.name; if (typeof value === 'string') name = value; } catch (_) {}
    try {
      const value = error?.message;
      if (typeof value === 'string') message = value;
      else if (typeof error === 'string') message = error;
      else if (typeof error === 'number' || typeof error === 'boolean' || typeof error === 'bigint') message = `${error}`;
    } catch (_) {}
    const unresolved = name === 'ReferenceError' && /^Can't find variable: (.*)$/s.exec(message);
    if (unresolved) message = `${unresolved[1]} is not defined`;
    return message ? `${name}: ${message}` : name;
  };
  const frames = error => {
    let stack;
    try { const value = error?.stack; stack = typeof value === 'string' ? value : ''; } catch (_) { stack = ''; }
    // Boa's frames (Linux and Windows: `    at name (workflow.js:2:7)`) are read
    // as JavaScriptCore's: an unnamed function's `<main>` is unnamed, a
    // construction is at the `(` after its callee and a member access at its
    // `.`, and a caller whose call is a proper tail call (`setup.tails`) is
    // not on the stack.
    const boa = frame => {
      const match = /^ {4}at (.*) \((.*)\)$/.exec(frame);
      if (!match) return null;
      const name = match[1] === '<main>' ? '' : match[1];
      const location = /^workflow\.js:(\d+):(\d+)$/.exec(match[2]);
      if (!location) return {kind: match[2] === 'native' ? 'native' : 'other', name};
      return {kind: 'script', name, line: Number(location[1]), column: Number(location[2])};
    };
    const read = (frame, index) => {
      if (index > 0 && frame.kind === 'script' && tails.some(([line, column]) => line === frame.line && column === frame.column)) return null;
      if (frame.kind !== 'script') return frame;
      const text = bodyLines[frame.line - 2] ?? '';
      const construct = /^new\s+[\w$.]+\s*/.exec(text.slice(frame.column - 1));
      if (construct) frame.column += construct[0].length;
      else if (frame.column > 2 && text[frame.column - 2] === '.' && /[\w$]/.test(text[frame.column - 1] ?? '')) frame.column -= 1;
      return frame;
    };
    const rows = stack.split('\n').filter(Boolean);
    const parsed = rows.length > 0 && rows.every(frame => frame.startsWith('    at '))
      ? rows.map(boa).filter(Boolean).map(read).filter(Boolean)
      : rows.map(frame => {
        const at = frame.lastIndexOf('@');
        const name = (at < 0 ? frame : frame.slice(0, at)).replace(/^async /, '');
        const location = at < 0 ? '' : frame.slice(at + 1);
        const match = /^workflow\.js:(\d+):(\d+)$/.exec(location);
        if (match) return {kind: 'script', name, line: Number(match[1]), column: Number(match[2])};
        return {kind: location === '[native code]' ? 'native' : 'other', name};
      });
    let last = -1;
    parsed.forEach((frame, index) => { if (frame.kind === 'script') last = index; });
    // JavaScriptCore can expose the generated async wrapper as an extra
    // anonymous frame on line 1. User code starts on line 2. Exclude the
    // wrapper before truncating so it cannot displace a caller.
    const kept = parsed.slice(0, last + 1).filter(frame =>
      frame.kind !== 'other' && !(frame.kind === 'script' && frame.line === 1));
    for (const [index, frame] of kept.entries()) {
      if (frame.kind !== 'script') continue;
      const before = (bodyLines[frame.line - 2] ?? '').slice(0, Math.max(0, frame.column - 1));
      const construct = frame.line > 1 && frame.line < closingLine && /new\s+[\w$.]+\s*$/.exec(before);
      frame.at = construct ? construct.index + 1 : frame.column;
      if (construct && index > 0 && kept[index - 1].kind === 'script') kept[index - 1].constructed = true;
    }
    let reachedMain = false;
    const lines = kept.map(frame => {
      if (frame.kind === 'native') return `    at ${frame.name} (native)`;
      const [line, column] = reference(frame.line, frame.at);
      const where = `workflow.js:${line}:${column}`;
      if (inBody(frame.line, frame.column)) reachedMain = true;
      if (!frame.name && frame.line === closingLine) return `    at ${where}`;
      const unnamed = !frame.name || frame.name === 'anonymous';
      const name = unnamed ? methodName(frame.line, frame.column) || '<anonymous>' : frame.constructed ? `new ${frame.name}` : frame.name;
      return `    at ${name} (${where})`;
    });
    if (parsed.slice(last + 1).some(frame => frame.name === '__workflowStart')) {
      lines.push('    at runInContext (native)', '    at Pr (/$bunfs/root/chunk-s7y0pmag.js:95:5519)', '    at <anonymous> (/$bunfs/root/chunk-s7y0pmag.js:96:8986)');
    } else if (reachedMain) {
      lines.push('    at <anonymous> (evalmachine.<anonymous>:1:42)');
    }
    return lines.slice(0, 5).map(line => line.length > 500 ? `${line.slice(0, 500)}\u2026` : line);
  };
  function __workflowStart() { return main(); }
  Promise.resolve().then(__workflowStart)
    .then(value => {
      if (typeof value === 'function') throw new Error('workflow result cannot be a function');
      // The run's value is handed back through `sanitizeVMValue` (2.1.337
      // @362368031): the 28000-level copy.
      const handed = sanitize(value);
      send(encode(handed === undefined ? {type: 'result'} : {type: 'result', value: handed}));
      done = true;
    })
    .catch(error => {
      send(encode({type: 'error', error: [header(error), ...frames(error)].join('\n')}));
      done = true;
    });
  globalThis.__workflowPump = () => { if (!done) pump(); return done; };
})();
