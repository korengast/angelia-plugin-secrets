import * as xmldom from '@xmldom/xmldom';

export * from '@xmldom/xmldom';

export class DOMParser extends xmldom.DOMParser {
  constructor(options) {
    if (options && options.errorHandler && typeof options.errorHandler === 'object' && !options.onError) {
      const handler = options.errorHandler;
      super({
        ...options,
        errorHandler: undefined,
        onError: (level, msg) => {
          if (level === 'warning') return;
          const fn = handler[level] || handler.error || handler.fatalError;
          if (typeof fn === 'function') {
            fn(new xmldom.ParseError(msg));
          }
        },
      });
    } else {
      super(options);
    }
  }
}
