var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __esm = (fn, res, err2) => function __init() {
  if (err2) throw err2[0];
  try {
    return fn && (res = (0, fn[__getOwnPropNames(fn)[0]])(fn = 0)), res;
  } catch (e) {
    throw err2 = [e], e;
  }
};
var __commonJS = (cb, mod) => function __require() {
  try {
    return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
  } catch (e) {
    throw mod = 0, e;
  }
};
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __reExport = (target, mod, secondTarget) => (__copyProps(target, mod, "default"), secondTarget && __copyProps(secondTarget, mod, "default"));
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// node_modules/@xmldom/xmldom/lib/conventions.js
var require_conventions = __commonJS({
  "node_modules/@xmldom/xmldom/lib/conventions.js"(exports) {
    "use strict";
    function find(list, predicate, ac) {
      if (ac === void 0) {
        ac = Array.prototype;
      }
      if (list && typeof ac.find === "function") {
        return ac.find.call(list, predicate);
      }
      for (var i2 = 0; i2 < list.length; i2++) {
        if (hasOwn(list, i2)) {
          var item = list[i2];
          if (predicate.call(void 0, item, i2, list)) {
            return item;
          }
        }
      }
    }
    function freeze(object, oc) {
      if (oc === void 0) {
        oc = Object;
      }
      if (oc && typeof oc.getOwnPropertyDescriptors === "function") {
        object = oc.create(null, oc.getOwnPropertyDescriptors(object));
      }
      return oc && typeof oc.freeze === "function" ? oc.freeze(object) : object;
    }
    function hasOwn(object, key) {
      return Object.prototype.hasOwnProperty.call(object, key);
    }
    function assign(target, source) {
      if (target === null || typeof target !== "object") {
        throw new TypeError("target is not an object");
      }
      for (var key in source) {
        if (hasOwn(source, key)) {
          target[key] = source[key];
        }
      }
      return target;
    }
    var HTML_BOOLEAN_ATTRIBUTES = freeze({
      allowfullscreen: true,
      async: true,
      autofocus: true,
      autoplay: true,
      checked: true,
      controls: true,
      default: true,
      defer: true,
      disabled: true,
      formnovalidate: true,
      hidden: true,
      ismap: true,
      itemscope: true,
      loop: true,
      multiple: true,
      muted: true,
      nomodule: true,
      novalidate: true,
      open: true,
      playsinline: true,
      readonly: true,
      required: true,
      reversed: true,
      selected: true
    });
    function isHTMLBooleanAttribute(name) {
      return hasOwn(HTML_BOOLEAN_ATTRIBUTES, name.toLowerCase());
    }
    var HTML_VOID_ELEMENTS = freeze({
      area: true,
      base: true,
      br: true,
      col: true,
      embed: true,
      hr: true,
      img: true,
      input: true,
      link: true,
      meta: true,
      param: true,
      source: true,
      track: true,
      wbr: true
    });
    function isHTMLVoidElement(tagName) {
      return hasOwn(HTML_VOID_ELEMENTS, tagName.toLowerCase());
    }
    var HTML_RAW_TEXT_ELEMENTS = freeze({
      script: false,
      style: false,
      textarea: true,
      title: true
    });
    function isHTMLRawTextElement(tagName) {
      var key = tagName.toLowerCase();
      return hasOwn(HTML_RAW_TEXT_ELEMENTS, key) && !HTML_RAW_TEXT_ELEMENTS[key];
    }
    function isHTMLEscapableRawTextElement(tagName) {
      var key = tagName.toLowerCase();
      return hasOwn(HTML_RAW_TEXT_ELEMENTS, key) && HTML_RAW_TEXT_ELEMENTS[key];
    }
    function isHTMLMimeType(mimeType) {
      return mimeType === MIME_TYPE.HTML;
    }
    function hasDefaultHTMLNamespace(mimeType) {
      return isHTMLMimeType(mimeType) || mimeType === MIME_TYPE.XML_XHTML_APPLICATION;
    }
    var MIME_TYPE = freeze({
      /**
       * `text/html`, the only mime type that triggers treating an XML document as HTML.
       *
       * @see https://www.iana.org/assignments/media-types/text/html IANA MimeType registration
       * @see https://en.wikipedia.org/wiki/HTML Wikipedia
       * @see https://developer.mozilla.org/en-US/docs/Web/API/DOMParser/parseFromString MDN
       * @see https://html.spec.whatwg.org/multipage/dynamic-markup-insertion.html#dom-domparser-parsefromstring
       *      WHATWG HTML Spec
       */
      HTML: "text/html",
      /**
       * `application/xml`, the standard mime type for XML documents.
       *
       * @see https://www.iana.org/assignments/media-types/application/xml IANA MimeType
       *      registration
       * @see https://tools.ietf.org/html/rfc7303#section-9.1 RFC 7303
       * @see https://en.wikipedia.org/wiki/XML_and_MIME Wikipedia
       */
      XML_APPLICATION: "application/xml",
      /**
       * `text/xml`, an alias for `application/xml`.
       *
       * @see https://tools.ietf.org/html/rfc7303#section-9.2 RFC 7303
       * @see https://www.iana.org/assignments/media-types/text/xml IANA MimeType registration
       * @see https://en.wikipedia.org/wiki/XML_and_MIME Wikipedia
       */
      XML_TEXT: "text/xml",
      /**
       * `application/xhtml+xml`, indicates an XML document that has the default HTML namespace,
       * but is parsed as an XML document.
       *
       * @see https://www.iana.org/assignments/media-types/application/xhtml+xml IANA MimeType
       *      registration
       * @see https://dom.spec.whatwg.org/#dom-domimplementation-createdocument WHATWG DOM Spec
       * @see https://en.wikipedia.org/wiki/XHTML Wikipedia
       */
      XML_XHTML_APPLICATION: "application/xhtml+xml",
      /**
       * `image/svg+xml`,
       *
       * @see https://www.iana.org/assignments/media-types/image/svg+xml IANA MimeType registration
       * @see https://www.w3.org/TR/SVG11/ W3C SVG 1.1
       * @see https://en.wikipedia.org/wiki/Scalable_Vector_Graphics Wikipedia
       */
      XML_SVG_IMAGE: "image/svg+xml"
    });
    var _MIME_TYPES = Object.keys(MIME_TYPE).map(function(key) {
      return MIME_TYPE[key];
    });
    function isValidMimeType(mimeType) {
      return _MIME_TYPES.indexOf(mimeType) > -1;
    }
    var NAMESPACE = freeze({
      /**
       * The XHTML namespace.
       *
       * @see http://www.w3.org/1999/xhtml
       */
      HTML: "http://www.w3.org/1999/xhtml",
      /**
       * The SVG namespace.
       *
       * @see http://www.w3.org/2000/svg
       */
      SVG: "http://www.w3.org/2000/svg",
      /**
       * The `xml:` namespace.
       *
       * @see http://www.w3.org/XML/1998/namespace
       */
      XML: "http://www.w3.org/XML/1998/namespace",
      /**
       * The `xmlns:` namespace.
       *
       * @see https://www.w3.org/2000/xmlns/
       */
      XMLNS: "http://www.w3.org/2000/xmlns/"
    });
    exports.assign = assign;
    exports.find = find;
    exports.freeze = freeze;
    exports.HTML_BOOLEAN_ATTRIBUTES = HTML_BOOLEAN_ATTRIBUTES;
    exports.HTML_RAW_TEXT_ELEMENTS = HTML_RAW_TEXT_ELEMENTS;
    exports.HTML_VOID_ELEMENTS = HTML_VOID_ELEMENTS;
    exports.hasDefaultHTMLNamespace = hasDefaultHTMLNamespace;
    exports.hasOwn = hasOwn;
    exports.isHTMLBooleanAttribute = isHTMLBooleanAttribute;
    exports.isHTMLRawTextElement = isHTMLRawTextElement;
    exports.isHTMLEscapableRawTextElement = isHTMLEscapableRawTextElement;
    exports.isHTMLMimeType = isHTMLMimeType;
    exports.isHTMLVoidElement = isHTMLVoidElement;
    exports.isValidMimeType = isValidMimeType;
    exports.MIME_TYPE = MIME_TYPE;
    exports.NAMESPACE = NAMESPACE;
  }
});

// node_modules/@xmldom/xmldom/lib/errors.js
var require_errors = __commonJS({
  "node_modules/@xmldom/xmldom/lib/errors.js"(exports) {
    "use strict";
    var conventions = require_conventions();
    function extendError(constructor, writableName) {
      constructor.prototype = Object.create(Error.prototype, {
        constructor: { value: constructor },
        name: { value: constructor.name, enumerable: true, writable: writableName }
      });
    }
    var DOMExceptionName = conventions.freeze({
      /**
       * the default value as defined by the spec
       */
      Error: "Error",
      /**
       * @deprecated
       * Use RangeError instead.
       */
      IndexSizeError: "IndexSizeError",
      /**
       * @deprecated
       * Just to match the related static code, not part of the spec.
       */
      DomstringSizeError: "DomstringSizeError",
      HierarchyRequestError: "HierarchyRequestError",
      WrongDocumentError: "WrongDocumentError",
      InvalidCharacterError: "InvalidCharacterError",
      /**
       * @deprecated
       * Just to match the related static code, not part of the spec.
       */
      NoDataAllowedError: "NoDataAllowedError",
      NoModificationAllowedError: "NoModificationAllowedError",
      NotFoundError: "NotFoundError",
      NotSupportedError: "NotSupportedError",
      InUseAttributeError: "InUseAttributeError",
      InvalidStateError: "InvalidStateError",
      SyntaxError: "SyntaxError",
      InvalidModificationError: "InvalidModificationError",
      NamespaceError: "NamespaceError",
      /**
       * @deprecated
       * Use TypeError for invalid arguments,
       * "NotSupportedError" DOMException for unsupported operations,
       * and "NotAllowedError" DOMException for denied requests instead.
       */
      InvalidAccessError: "InvalidAccessError",
      /**
       * @deprecated
       * Just to match the related static code, not part of the spec.
       */
      ValidationError: "ValidationError",
      /**
       * @deprecated
       * Use TypeError instead.
       */
      TypeMismatchError: "TypeMismatchError",
      SecurityError: "SecurityError",
      NetworkError: "NetworkError",
      AbortError: "AbortError",
      /**
       * @deprecated
       * Just to match the related static code, not part of the spec.
       */
      URLMismatchError: "URLMismatchError",
      QuotaExceededError: "QuotaExceededError",
      TimeoutError: "TimeoutError",
      InvalidNodeTypeError: "InvalidNodeTypeError",
      DataCloneError: "DataCloneError",
      EncodingError: "EncodingError",
      NotReadableError: "NotReadableError",
      UnknownError: "UnknownError",
      ConstraintError: "ConstraintError",
      DataError: "DataError",
      TransactionInactiveError: "TransactionInactiveError",
      ReadOnlyError: "ReadOnlyError",
      VersionError: "VersionError",
      OperationError: "OperationError",
      NotAllowedError: "NotAllowedError",
      OptOutError: "OptOutError"
    });
    var DOMExceptionNames = Object.keys(DOMExceptionName);
    function isValidDomExceptionCode(value) {
      return typeof value === "number" && value >= 1 && value <= 25;
    }
    function endsWithError(value) {
      return typeof value === "string" && value.substring(value.length - DOMExceptionName.Error.length) === DOMExceptionName.Error;
    }
    function DOMException(messageOrCode, nameOrMessage) {
      if (isValidDomExceptionCode(messageOrCode)) {
        this.name = DOMExceptionNames[messageOrCode];
        this.message = nameOrMessage || "";
      } else {
        this.message = messageOrCode;
        this.name = endsWithError(nameOrMessage) ? nameOrMessage : DOMExceptionName.Error;
      }
      if (Error.captureStackTrace) Error.captureStackTrace(this, DOMException);
    }
    extendError(DOMException, true);
    Object.defineProperties(DOMException.prototype, {
      code: {
        enumerable: true,
        get: function() {
          var code = DOMExceptionNames.indexOf(this.name);
          if (isValidDomExceptionCode(code)) return code;
          return 0;
        }
      }
    });
    var ExceptionCode = {
      INDEX_SIZE_ERR: 1,
      DOMSTRING_SIZE_ERR: 2,
      HIERARCHY_REQUEST_ERR: 3,
      WRONG_DOCUMENT_ERR: 4,
      INVALID_CHARACTER_ERR: 5,
      NO_DATA_ALLOWED_ERR: 6,
      NO_MODIFICATION_ALLOWED_ERR: 7,
      NOT_FOUND_ERR: 8,
      NOT_SUPPORTED_ERR: 9,
      INUSE_ATTRIBUTE_ERR: 10,
      INVALID_STATE_ERR: 11,
      SYNTAX_ERR: 12,
      INVALID_MODIFICATION_ERR: 13,
      NAMESPACE_ERR: 14,
      INVALID_ACCESS_ERR: 15,
      VALIDATION_ERR: 16,
      TYPE_MISMATCH_ERR: 17,
      SECURITY_ERR: 18,
      NETWORK_ERR: 19,
      ABORT_ERR: 20,
      URL_MISMATCH_ERR: 21,
      QUOTA_EXCEEDED_ERR: 22,
      TIMEOUT_ERR: 23,
      INVALID_NODE_TYPE_ERR: 24,
      DATA_CLONE_ERR: 25
    };
    var entries = Object.entries(ExceptionCode);
    for (i2 = 0; i2 < entries.length; i2++) {
      key = entries[i2][0];
      DOMException[key] = entries[i2][1];
    }
    var key;
    var i2;
    function ParseError2(message, locator, cause) {
      this.message = message;
      this.locator = locator;
      this.cause = cause;
      if (Error.captureStackTrace) Error.captureStackTrace(this, ParseError2);
    }
    extendError(ParseError2);
    exports.DOMException = DOMException;
    exports.DOMExceptionName = DOMExceptionName;
    exports.ExceptionCode = ExceptionCode;
    exports.ParseError = ParseError2;
  }
});

// node_modules/@xmldom/xmldom/lib/grammar.js
var require_grammar = __commonJS({
  "node_modules/@xmldom/xmldom/lib/grammar.js"(exports) {
    "use strict";
    function detectUnicodeSupport(RegExpImpl) {
      try {
        if (typeof RegExpImpl !== "function") {
          RegExpImpl = RegExp;
        }
        var match = new RegExpImpl("\u{1D306}", "u").exec("\u{1D306}");
        return !!match && match[0].length === 2;
      } catch (error) {
      }
      return false;
    }
    var UNICODE_SUPPORT = detectUnicodeSupport();
    function chars(regexp) {
      if (regexp.source[0] !== "[") {
        throw new Error(regexp + " can not be used with chars");
      }
      return regexp.source.slice(1, regexp.source.lastIndexOf("]"));
    }
    function chars_without(regexp, search) {
      if (regexp.source[0] !== "[") {
        throw new Error("/" + regexp.source + "/ can not be used with chars_without");
      }
      if (!search || typeof search !== "string") {
        throw new Error(JSON.stringify(search) + " is not a valid search");
      }
      if (regexp.source.indexOf(search) === -1) {
        throw new Error('"' + search + '" is not is /' + regexp.source + "/");
      }
      if (search === "-" && regexp.source.indexOf(search) !== 1) {
        throw new Error('"' + search + '" is not at the first postion of /' + regexp.source + "/");
      }
      return new RegExp(regexp.source.replace(search, ""), UNICODE_SUPPORT ? "u" : "");
    }
    function reg(args) {
      var self = this;
      return new RegExp(
        Array.prototype.slice.call(arguments).map(function(part) {
          var isStr = typeof part === "string";
          if (isStr && self === void 0 && part === "|") {
            throw new Error("use regg instead of reg to wrap expressions with `|`!");
          }
          return isStr ? part : part.source;
        }).join(""),
        UNICODE_SUPPORT ? "u" : ""
      );
    }
    function regg(args) {
      if (arguments.length === 0) {
        throw new Error("no parameters provided");
      }
      return reg.apply(regg, ["(?:"].concat(Array.prototype.slice.call(arguments), [")"]));
    }
    var UNICODE_REPLACEMENT_CHARACTER = "\uFFFD";
    var Char = /[-\x09\x0A\x0D\x20-\x2C\x2E-\uD7FF\uE000-\uFFFD]/;
    if (UNICODE_SUPPORT) {
      Char = reg("[", chars(Char), "\\u{10000}-\\u{10FFFF}", "]");
    }
    var InvalidChar = new RegExp("[^" + chars(Char) + "]", UNICODE_SUPPORT ? "u" : "");
    var _SChar = /[\x20\x09\x0D\x0A]/;
    var SChar_s = chars(_SChar);
    var S = reg(_SChar, "+");
    var S_OPT = reg(_SChar, "*");
    var NameStartChar = /[:_a-zA-Z\xC0-\xD6\xD8-\xF6\xF8-\u02FF\u0370-\u1FFF\u200C-\u200D\u2070-\u218F\u2C00-\u2FEF\u3001-\uD7FF\uF900-\uFDCF\uFDF0-\uFFFD]/;
    if (UNICODE_SUPPORT) {
      NameStartChar = reg("[", chars(NameStartChar), "\\u{10000}-\\u{10FFFF}", "]");
    }
    var NameStartChar_s = chars(NameStartChar);
    var NameChar = reg("[", NameStartChar_s, chars(/[-.0-9\xB7]/), chars(/[\u0300-\u036F\u203F-\u2040]/), "]");
    var Name = reg(NameStartChar, NameChar, "*");
    var Name_exact = reg("^", Name, "$");
    var Nmtoken = reg(NameChar, "+");
    var EntityRef = reg("&", Name, ";");
    var CharRef = regg(/&#[0-9]+;|&#x[0-9a-fA-F]+;/);
    var Reference = regg(EntityRef, "|", CharRef);
    var PEReference = reg("%", Name, ";");
    var EntityValue = regg(
      reg('"', regg(/[^%&"]/, "|", PEReference, "|", Reference), "*", '"'),
      "|",
      reg("'", regg(/[^%&']/, "|", PEReference, "|", Reference), "*", "'")
    );
    var AttValue = regg('"', regg(/[^<&"]/, "|", Reference), "*", '"', "|", "'", regg(/[^<&']/, "|", Reference), "*", "'");
    var NCNameStartChar = chars_without(NameStartChar, ":");
    var NCNameChar = chars_without(NameChar, ":");
    var NCName = reg(NCNameStartChar, NCNameChar, "*");
    var NCName_exact = reg("^", NCName, "$");
    var QName = reg(NCName, regg(":", NCName), "?");
    var QName_exact = reg("^", QName, "$");
    var QName_group = reg("(", QName, ")");
    var SystemLiteral = regg(/"[^"]*"|'[^']*'/);
    var PI = reg(/^<\?/, "(", Name, ")", regg(S, "(?!", _SChar, ")(", Char, "*?)"), "?", /\?>/);
    var PubidChar = /[\x20\x0D\x0Aa-zA-Z0-9-'()+,./:=?;!*#@$_%]/;
    var PubidLiteral = regg('"', PubidChar, '*"', "|", "'", chars_without(PubidChar, "'"), "*'");
    var COMMENT_START = "<!--";
    var COMMENT_END = "-->";
    var Comment = reg(COMMENT_START, regg(chars_without(Char, "-"), "|", reg("-", chars_without(Char, "-"))), "*", COMMENT_END);
    var PCDATA = "#PCDATA";
    var Mixed = regg(
      reg(/\(/, S_OPT, PCDATA, regg(S_OPT, /\|/, S_OPT, QName), "*", S_OPT, /\)\*/),
      "|",
      reg(/\(/, S_OPT, PCDATA, S_OPT, /\)/)
    );
    var _children_quantity = /[?*+]?/;
    var children = reg(
      /\([^>]+\)/,
      _children_quantity
      /*regg(choice, '|', seq), _children_quantity*/
    );
    var contentspec = regg("EMPTY", "|", "ANY", "|", Mixed, "|", children);
    var ELEMENTDECL_START = "<!ELEMENT";
    var elementdecl = reg(ELEMENTDECL_START, S, regg(QName, "|", PEReference), S, regg(contentspec, "|", PEReference), S_OPT, ">");
    var NotationType = reg("NOTATION", S, /\(/, S_OPT, Name, regg(S_OPT, /\|/, S_OPT, Name), "*", S_OPT, /\)/);
    var Enumeration = reg(/\(/, S_OPT, Nmtoken, regg(S_OPT, /\|/, S_OPT, Nmtoken), "*", S_OPT, /\)/);
    var EnumeratedType = regg(NotationType, "|", Enumeration);
    var AttType = regg(/CDATA|ID|IDREF|IDREFS|ENTITY|ENTITIES|NMTOKEN|NMTOKENS/, "|", EnumeratedType);
    var DefaultDecl = regg(/#REQUIRED|#IMPLIED/, "|", regg(regg("#FIXED", S), "?", AttValue));
    var AttDef = regg(S, Name, S, AttType, S, DefaultDecl);
    var ATTLIST_DECL_START = "<!ATTLIST";
    var AttlistDecl = reg(ATTLIST_DECL_START, S, Name, AttDef, "*", S_OPT, ">");
    var ABOUT_LEGACY_COMPAT = "about:legacy-compat";
    var ABOUT_LEGACY_COMPAT_SystemLiteral = regg('"' + ABOUT_LEGACY_COMPAT + '"', "|", "'" + ABOUT_LEGACY_COMPAT + "'");
    var SYSTEM = "SYSTEM";
    var PUBLIC = "PUBLIC";
    var ExternalID = regg(regg(SYSTEM, S, SystemLiteral), "|", regg(PUBLIC, S, PubidLiteral, S, SystemLiteral));
    var ExternalID_match = reg(
      "^",
      regg(
        regg(SYSTEM, S, "(?<SystemLiteralOnly>", SystemLiteral, ")"),
        "|",
        regg(PUBLIC, S, "(?<PubidLiteral>", PubidLiteral, ")", S, "(?<SystemLiteral>", SystemLiteral, ")")
      )
    );
    var PubidLiteral_match = reg("^", PubidLiteral, "$");
    var SystemLiteral_match = reg("^", SystemLiteral, "$");
    var NDataDecl = regg(S, "NDATA", S, Name);
    var EntityDef = regg(EntityValue, "|", regg(ExternalID, NDataDecl, "?"));
    var ENTITY_DECL_START = "<!ENTITY";
    var GEDecl = reg(ENTITY_DECL_START, S, Name, S, EntityDef, S_OPT, ">");
    var PEDef = regg(EntityValue, "|", ExternalID);
    var PEDecl = reg(ENTITY_DECL_START, S, "%", S, Name, S, PEDef, S_OPT, ">");
    var EntityDecl = regg(GEDecl, "|", PEDecl);
    var PublicID = reg(PUBLIC, S, PubidLiteral);
    var NotationDecl = reg("<!NOTATION", S, Name, S, regg(ExternalID, "|", PublicID), S_OPT, ">");
    var Eq = reg(S_OPT, "=", S_OPT);
    var VersionNum = /1[.]\d+/;
    var VersionInfo = reg(S, "version", Eq, regg("'", VersionNum, "'", "|", '"', VersionNum, '"'));
    var EncName = /[A-Za-z][-A-Za-z0-9._]*/;
    var EncodingDecl = regg(S, "encoding", Eq, regg('"', EncName, '"', "|", "'", EncName, "'"));
    var SDDecl = regg(S, "standalone", Eq, regg("'", regg("yes", "|", "no"), "'", "|", '"', regg("yes", "|", "no"), '"'));
    var XMLDecl = reg(/^<\?xml/, VersionInfo, EncodingDecl, "?", SDDecl, "?", S_OPT, /\?>/);
    var DOCTYPE_DECL_START = "<!DOCTYPE";
    var CDATA_START = "<![CDATA[";
    var CDATA_END = "]]>";
    var CDStart = /<!\[CDATA\[/;
    var CDEnd = /\]\]>/;
    var CData = reg(Char, "*?", CDEnd);
    var CDSect = reg(CDStart, CData);
    exports.chars = chars;
    exports.chars_without = chars_without;
    exports.detectUnicodeSupport = detectUnicodeSupport;
    exports.reg = reg;
    exports.regg = regg;
    exports.ABOUT_LEGACY_COMPAT = ABOUT_LEGACY_COMPAT;
    exports.ABOUT_LEGACY_COMPAT_SystemLiteral = ABOUT_LEGACY_COMPAT_SystemLiteral;
    exports.AttlistDecl = AttlistDecl;
    exports.CDATA_START = CDATA_START;
    exports.CDATA_END = CDATA_END;
    exports.CDSect = CDSect;
    exports.Char = Char;
    exports.Comment = Comment;
    exports.COMMENT_START = COMMENT_START;
    exports.COMMENT_END = COMMENT_END;
    exports.DOCTYPE_DECL_START = DOCTYPE_DECL_START;
    exports.elementdecl = elementdecl;
    exports.EntityDecl = EntityDecl;
    exports.EntityValue = EntityValue;
    exports.ExternalID = ExternalID;
    exports.ExternalID_match = ExternalID_match;
    exports.Name = Name;
    exports.Name_exact = Name_exact;
    exports.NCName_exact = NCName_exact;
    exports.NotationDecl = NotationDecl;
    exports.Reference = Reference;
    exports.PEReference = PEReference;
    exports.PI = PI;
    exports.PUBLIC = PUBLIC;
    exports.PubidLiteral = PubidLiteral;
    exports.PubidLiteral_match = PubidLiteral_match;
    exports.QName = QName;
    exports.QName_exact = QName_exact;
    exports.QName_group = QName_group;
    exports.S = S;
    exports.SChar_s = SChar_s;
    exports.S_OPT = S_OPT;
    exports.SYSTEM = SYSTEM;
    exports.SystemLiteral = SystemLiteral;
    exports.SystemLiteral_match = SystemLiteral_match;
    exports.InvalidChar = InvalidChar;
    exports.UNICODE_REPLACEMENT_CHARACTER = UNICODE_REPLACEMENT_CHARACTER;
    exports.UNICODE_SUPPORT = UNICODE_SUPPORT;
    exports.XMLDecl = XMLDecl;
  }
});

// node_modules/@xmldom/xmldom/lib/dom.js
var require_dom = __commonJS({
  "node_modules/@xmldom/xmldom/lib/dom.js"(exports) {
    "use strict";
    var conventions = require_conventions();
    var find = conventions.find;
    var hasDefaultHTMLNamespace = conventions.hasDefaultHTMLNamespace;
    var hasOwn = conventions.hasOwn;
    var isHTMLMimeType = conventions.isHTMLMimeType;
    var isHTMLRawTextElement = conventions.isHTMLRawTextElement;
    var isHTMLVoidElement = conventions.isHTMLVoidElement;
    var MIME_TYPE = conventions.MIME_TYPE;
    var NAMESPACE = conventions.NAMESPACE;
    var PDC = /* @__PURE__ */ Symbol();
    var errors = require_errors();
    var DOMException = errors.DOMException;
    var DOMExceptionName = errors.DOMExceptionName;
    var g = require_grammar();
    function checkSymbol(symbol) {
      if (symbol !== PDC) {
        throw new TypeError("Illegal constructor");
      }
    }
    function notEmptyString(input) {
      return input !== "";
    }
    function splitOnASCIIWhitespace(input) {
      return input ? input.split(/[\t\n\f\r ]+/).filter(notEmptyString) : [];
    }
    function orderedSetReducer(current, element) {
      if (!hasOwn(current, element)) {
        current[element] = true;
      }
      return current;
    }
    function toOrderedSet(input) {
      if (!input) return [];
      var list = splitOnASCIIWhitespace(input);
      return Object.keys(list.reduce(orderedSetReducer, {}));
    }
    function arrayIncludes(list) {
      return function(element) {
        return list && list.indexOf(element) !== -1;
      };
    }
    function validateQualifiedName(qualifiedName) {
      if (!g.QName_exact.test(qualifiedName)) {
        throw new DOMException(DOMException.INVALID_CHARACTER_ERR, 'invalid character in qualified name "' + qualifiedName + '"');
      }
    }
    function validateAndExtract(namespace, qualifiedName) {
      validateQualifiedName(qualifiedName);
      namespace = namespace || null;
      var prefix = null;
      var localName = qualifiedName;
      if (qualifiedName.indexOf(":") >= 0) {
        var splitResult = qualifiedName.split(":");
        prefix = splitResult[0];
        localName = splitResult[1];
      }
      if (prefix !== null && namespace === null) {
        throw new DOMException(DOMException.NAMESPACE_ERR, "prefix is non-null and namespace is null");
      }
      if (prefix === "xml" && namespace !== conventions.NAMESPACE.XML) {
        throw new DOMException(DOMException.NAMESPACE_ERR, 'prefix is "xml" and namespace is not the XML namespace');
      }
      if ((prefix === "xmlns" || qualifiedName === "xmlns") && namespace !== conventions.NAMESPACE.XMLNS) {
        throw new DOMException(
          DOMException.NAMESPACE_ERR,
          'either qualifiedName or prefix is "xmlns" and namespace is not the XMLNS namespace'
        );
      }
      if (namespace === conventions.NAMESPACE.XMLNS && prefix !== "xmlns" && qualifiedName !== "xmlns") {
        throw new DOMException(
          DOMException.NAMESPACE_ERR,
          'namespace is the XMLNS namespace and neither qualifiedName nor prefix is "xmlns"'
        );
      }
      return [namespace, prefix, localName];
    }
    function copy(src, dest) {
      for (var p in src) {
        if (hasOwn(src, p)) {
          dest[p] = src[p];
        }
      }
    }
    function _extends(Class, Super) {
      var pt = Class.prototype;
      if (!(pt instanceof Super)) {
        let t = function() {
        };
        t.prototype = Super.prototype;
        t = new t();
        copy(pt, t);
        Class.prototype = pt = t;
      }
      if (pt.constructor != Class) {
        if (typeof Class != "function") {
          console.error("unknown Class:" + Class);
        }
        pt.constructor = Class;
      }
    }
    var NodeType = {};
    var ELEMENT_NODE = NodeType.ELEMENT_NODE = 1;
    var ATTRIBUTE_NODE = NodeType.ATTRIBUTE_NODE = 2;
    var TEXT_NODE = NodeType.TEXT_NODE = 3;
    var CDATA_SECTION_NODE = NodeType.CDATA_SECTION_NODE = 4;
    var ENTITY_REFERENCE_NODE = NodeType.ENTITY_REFERENCE_NODE = 5;
    var ENTITY_NODE = NodeType.ENTITY_NODE = 6;
    var PROCESSING_INSTRUCTION_NODE = NodeType.PROCESSING_INSTRUCTION_NODE = 7;
    var COMMENT_NODE = NodeType.COMMENT_NODE = 8;
    var DOCUMENT_NODE = NodeType.DOCUMENT_NODE = 9;
    var DOCUMENT_TYPE_NODE = NodeType.DOCUMENT_TYPE_NODE = 10;
    var DOCUMENT_FRAGMENT_NODE = NodeType.DOCUMENT_FRAGMENT_NODE = 11;
    var NOTATION_NODE = NodeType.NOTATION_NODE = 12;
    var DocumentPosition = conventions.freeze({
      DOCUMENT_POSITION_DISCONNECTED: 1,
      DOCUMENT_POSITION_PRECEDING: 2,
      DOCUMENT_POSITION_FOLLOWING: 4,
      DOCUMENT_POSITION_CONTAINS: 8,
      DOCUMENT_POSITION_CONTAINED_BY: 16,
      DOCUMENT_POSITION_IMPLEMENTATION_SPECIFIC: 32
    });
    function commonAncestor(a, b) {
      if (b.length < a.length) return commonAncestor(b, a);
      var c = null;
      for (var n in a) {
        if (a[n] !== b[n]) return c;
        c = a[n];
      }
      return c;
    }
    function docGUID(doc) {
      if (!doc.guid) doc.guid = Math.random();
      return doc.guid;
    }
    function NodeList() {
    }
    NodeList.prototype = {
      /**
       * The number of nodes in the list. The range of valid child node indices is 0 to length-1
       * inclusive.
       *
       * @type {number}
       */
      length: 0,
      /**
       * Returns the item at `index`. If index is greater than or equal to the number of nodes in
       * the list, this returns null.
       *
       * @param index
       * Unsigned long Index into the collection.
       * @returns {Node | null}
       * The node at position `index` in the NodeList,
       * or null if that is not a valid index.
       */
      item: function(index) {
        return index >= 0 && index < this.length ? this[index] : null;
      },
      /**
       * Returns a string representation of the NodeList.
       *
       * Accepts the same `options` object as `XMLSerializer.prototype.serializeToString`
       * (`requireWellFormed`, `splitCDATASections`, `nodeFilter`). Passing a function is treated as
       * a legacy `nodeFilter` for backward compatibility.
       *
       * @param {Object | function} [options]
       * @param {boolean} [options.requireWellFormed=false]
       * @param {boolean} [options.splitCDATASections=true]
       * @param {function} [options.nodeFilter]
       * @returns {string}
       */
      toString: function(options) {
        var opts;
        if (typeof options === "function") {
          opts = { requireWellFormed: false, splitCDATASections: true, nodeFilter: options };
        } else if (!!options) {
          opts = {
            requireWellFormed: !!options.requireWellFormed,
            splitCDATASections: options.splitCDATASections !== false,
            nodeFilter: options.nodeFilter || null
          };
        } else {
          opts = { requireWellFormed: false, splitCDATASections: true, nodeFilter: null };
        }
        for (var buf = [], i2 = 0; i2 < this.length; i2++) {
          serializeToString(this[i2], buf, null, opts);
        }
        return buf.join("");
      },
      /**
       * Filters the NodeList based on a predicate.
       *
       * @param {function(Node): boolean} predicate
       * - A predicate function to filter the NodeList.
       * @returns {Node[]}
       * An array of nodes that satisfy the predicate.
       * @private
       */
      filter: function(predicate) {
        return Array.prototype.filter.call(this, predicate);
      },
      /**
       * Returns the first index at which a given node can be found in the NodeList, or -1 if it is
       * not present.
       *
       * @param {Node} item
       * - The Node item to locate in the NodeList.
       * @returns {number}
       * The first index of the node in the NodeList; -1 if not found.
       * @private
       */
      indexOf: function(item) {
        return Array.prototype.indexOf.call(this, item);
      }
    };
    NodeList.prototype[Symbol.iterator] = function() {
      var me = this;
      var index = 0;
      return {
        next: function() {
          if (index < me.length) {
            return {
              value: me[index++],
              done: false
            };
          } else {
            return {
              done: true
            };
          }
        },
        return: function() {
          return {
            done: true
          };
        }
      };
    };
    function LiveNodeList(node, refresh) {
      this._node = node;
      this._refresh = refresh;
      _updateLiveList(this);
    }
    function _updateLiveList(list) {
      var inc = list._node._inc || list._node.ownerDocument._inc;
      if (list._inc !== inc) {
        var ls = list._refresh(list._node);
        __set__(list, "length", ls.length);
        if (!list.$$length || ls.length < list.$$length) {
          for (var i2 = ls.length; i2 in list; i2++) {
            if (hasOwn(list, i2)) {
              delete list[i2];
            }
          }
        }
        copy(ls, list);
        list._inc = inc;
      }
    }
    LiveNodeList.prototype.item = function(i2) {
      _updateLiveList(this);
      return this[i2] || null;
    };
    _extends(LiveNodeList, NodeList);
    function NamedNodeMap() {
      this._nsIndex = /* @__PURE__ */ Object.create(null);
      this._noNsIndex = /* @__PURE__ */ Object.create(null);
    }
    function _findNodeIndex(list, node) {
      var i2 = 0;
      while (i2 < list.length) {
        if (list[i2] === node) {
          return i2;
        }
        i2++;
      }
    }
    function _nnmBucket(map, namespaceURI, create2) {
      if (!namespaceURI) {
        return map._noNsIndex;
      }
      var bucket = map._nsIndex[namespaceURI];
      if (!bucket && create2) {
        bucket = map._nsIndex[namespaceURI] = /* @__PURE__ */ Object.create(null);
      }
      return bucket;
    }
    function _nnmIndexFind(map, namespaceURI, localName) {
      var bucket = _nnmBucket(map, namespaceURI, false);
      var found = bucket && bucket[localName];
      return found ? found : null;
    }
    function _nnmIndexAdd(map, attr) {
      _nnmBucket(map, attr.namespaceURI, true)[attr.localName] = attr;
    }
    function _nnmIndexRemove(map, attr) {
      var bucket = _nnmBucket(map, attr.namespaceURI, false);
      if (bucket) {
        delete bucket[attr.localName];
      }
    }
    function _addNamedNode(el, list, newAttr, oldAttr) {
      if (oldAttr) {
        list[_findNodeIndex(list, oldAttr)] = newAttr;
      } else {
        list[list.length] = newAttr;
        list.length++;
      }
      _nnmIndexAdd(list, newAttr);
      if (el) {
        newAttr.ownerElement = el;
        var doc = el.ownerDocument;
        if (doc) {
          oldAttr && _onRemoveAttribute(doc, el, oldAttr);
          _onAddAttribute(doc, el, newAttr);
        }
      }
    }
    function _removeNamedNode(el, list, attr) {
      var i2 = _findNodeIndex(list, attr);
      if (i2 >= 0) {
        var lastIndex = list.length - 1;
        while (i2 <= lastIndex) {
          list[i2] = list[++i2];
        }
        list.length = lastIndex;
        _nnmIndexRemove(list, attr);
        if (el) {
          var doc = el.ownerDocument;
          if (doc) {
            _onRemoveAttribute(doc, el, attr);
          }
          attr.ownerElement = null;
        }
      }
    }
    NamedNodeMap.prototype = {
      length: 0,
      item: NodeList.prototype.item,
      /**
       * Get an attribute by name. Note: Name is in lower case in case of HTML namespace and
       * document.
       *
       * @param {string} localName
       * The local name of the attribute.
       * @returns {Attr | null}
       * The attribute with the given local name, or null if no such attribute exists.
       * @see https://dom.spec.whatwg.org/#concept-element-attributes-get-by-name
       */
      getNamedItem: function(localName) {
        if (this._ownerElement && this._ownerElement._isInHTMLDocumentAndNamespace()) {
          localName = localName.toLowerCase();
        }
        var i2 = 0;
        while (i2 < this.length) {
          var attr = this[i2];
          if (attr.nodeName === localName) {
            return attr;
          }
          i2++;
        }
        return null;
      },
      /**
       * Set an attribute.
       *
       * @param {Attr} attr
       * The attribute to set.
       * @returns {Attr | null}
       * The old attribute with the same local name and namespace URI as the new one, or null if no
       * such attribute exists.
       * @throws {DOMException}
       * With code:
       * - {@link INUSE_ATTRIBUTE_ERR} - If the attribute is already an attribute of another
       * element.
       * @see https://dom.spec.whatwg.org/#concept-element-attributes-set
       */
      setNamedItem: function(attr) {
        var el = attr.ownerElement;
        if (el && el !== this._ownerElement) {
          throw new DOMException(DOMException.INUSE_ATTRIBUTE_ERR);
        }
        var oldAttr = _nnmIndexFind(this, attr.namespaceURI, attr.localName);
        if (oldAttr === attr) {
          return attr;
        }
        _addNamedNode(this._ownerElement, this, attr, oldAttr);
        return oldAttr;
      },
      /**
       * Set an attribute, replacing an existing attribute with the same local name and namespace
       * URI if one exists.
       *
       * @param {Attr} attr
       * The attribute to set.
       * @returns {Attr | null}
       * The old attribute with the same local name and namespace URI as the new one, or null if no
       * such attribute exists.
       * @throws {DOMException}
       * Throws a DOMException with the name "InUseAttributeError" if the attribute is already an
       * attribute of another element.
       * @see https://dom.spec.whatwg.org/#concept-element-attributes-set
       */
      setNamedItemNS: function(attr) {
        return this.setNamedItem(attr);
      },
      /**
       * Removes an attribute specified by the local name.
       *
       * @param {string} localName
       * The local name of the attribute to be removed.
       * @returns {Attr}
       * The attribute node that was removed.
       * @throws {DOMException}
       * With code:
       * - {@link DOMException.NOT_FOUND_ERR} if no attribute with the given name is found.
       * @see https://dom.spec.whatwg.org/#dom-namednodemap-removenameditem
       * @see https://dom.spec.whatwg.org/#concept-element-attributes-remove-by-name
       */
      removeNamedItem: function(localName) {
        var attr = this.getNamedItem(localName);
        if (!attr) {
          throw new DOMException(DOMException.NOT_FOUND_ERR, localName);
        }
        _removeNamedNode(this._ownerElement, this, attr);
        return attr;
      },
      /**
       * Removes an attribute specified by the namespace and local name.
       *
       * @param {string | null} namespaceURI
       * The namespace URI of the attribute to be removed.
       * @param {string} localName
       * The local name of the attribute to be removed.
       * @returns {Attr}
       * The attribute node that was removed.
       * @throws {DOMException}
       * With code:
       * - {@link DOMException.NOT_FOUND_ERR} if no attribute with the given namespace URI and local
       * name is found.
       * @see https://dom.spec.whatwg.org/#dom-namednodemap-removenameditemns
       * @see https://dom.spec.whatwg.org/#concept-element-attributes-remove-by-namespace
       */
      removeNamedItemNS: function(namespaceURI, localName) {
        var attr = this.getNamedItemNS(namespaceURI, localName);
        if (!attr) {
          throw new DOMException(DOMException.NOT_FOUND_ERR, namespaceURI ? namespaceURI + " : " + localName : localName);
        }
        _removeNamedNode(this._ownerElement, this, attr);
        return attr;
      },
      /**
       * Get an attribute by namespace and local name.
       *
       * @param {string | null} namespaceURI
       * The namespace URI of the attribute.
       * @param {string} localName
       * The local name of the attribute.
       * @returns {Attr | null}
       * The attribute with the given namespace URI and local name, or null if no such attribute
       * exists.
       * @see https://dom.spec.whatwg.org/#concept-element-attributes-get-by-namespace
       */
      getNamedItemNS: function(namespaceURI, localName) {
        if (!namespaceURI) {
          namespaceURI = null;
        }
        var i2 = 0;
        while (i2 < this.length) {
          var node = this[i2];
          if (node.localName === localName && node.namespaceURI === namespaceURI) {
            return node;
          }
          i2++;
        }
        return null;
      }
    };
    NamedNodeMap.prototype[Symbol.iterator] = function() {
      var me = this;
      var index = 0;
      return {
        next: function() {
          if (index < me.length) {
            return {
              value: me[index++],
              done: false
            };
          } else {
            return {
              done: true
            };
          }
        },
        return: function() {
          return {
            done: true
          };
        }
      };
    };
    function DOMImplementation() {
    }
    DOMImplementation.prototype = {
      /**
       * Test if the DOM implementation implements a specific feature and version, as specified in
       * {@link https://www.w3.org/TR/DOM-Level-3-Core/core.html#DOMFeatures DOM Features}.
       *
       * The DOMImplementation.hasFeature() method returns a Boolean flag indicating if a given
       * feature is supported. The different implementations fairly diverged in what kind of
       * features were reported. The latest version of the spec settled to force this method to
       * always return true, where the functionality was accurate and in use.
       *
       * @deprecated
       * It is deprecated and modern browsers return true in all cases.
       * @function DOMImplementation#hasFeature
       * @param {string} feature
       * The name of the feature to test.
       * @param {string} [version]
       * This is the version number of the feature to test.
       * @returns {boolean}
       * Always returns true.
       * @see https://developer.mozilla.org/en-US/docs/Web/API/DOMImplementation/hasFeature MDN
       * @see https://www.w3.org/TR/REC-DOM-Level-1/level-one-core.html#ID-5CED94D7 DOM Level 1 Core
       * @see https://dom.spec.whatwg.org/#dom-domimplementation-hasfeature DOM Living Standard
       * @see https://www.w3.org/TR/DOM-Level-3-Core/core.html#ID-5CED94D7 DOM Level 3 Core
       */
      hasFeature: function(feature, version) {
        return true;
      },
      /**
       * Creates a DOM Document object of the specified type with its document element. Note that
       * based on the {@link DocumentType}
       * given to create the document, the implementation may instantiate specialized
       * {@link Document} objects that support additional features than the "Core", such as "HTML"
       * {@link https://www.w3.org/TR/DOM-Level-3-Core/references.html#DOM2HTML DOM Level 2 HTML}.
       * On the other hand, setting the {@link DocumentType} after the document was created makes
       * this very unlikely to happen. Alternatively, specialized {@link Document} creation methods,
       * such as createHTMLDocument
       * {@link https://www.w3.org/TR/DOM-Level-3-Core/references.html#DOM2HTML DOM Level 2 HTML},
       * can be used to obtain specific types of {@link Document} objects.
       *
       * __It behaves slightly different from the description in the living standard__:
       * - There is no interface/class `XMLDocument`, it returns a `Document`
       * instance (with it's `type` set to `'xml'`).
       * - `encoding`, `mode`, `origin`, `url` fields are currently not declared.
       *
       * @function DOMImplementation.createDocument
       * @param {string | null} namespaceURI
       * The
       * {@link https://www.w3.org/TR/DOM-Level-3-Core/glossary.html#dt-namespaceURI namespace URI}
       * of the document element to create or null.
       * @param {string | null} qualifiedName
       * The
       * {@link https://www.w3.org/TR/DOM-Level-3-Core/glossary.html#dt-qualifiedname qualified name}
       * of the document element to be created or null.
       * @param {DocumentType | null} [doctype=null]
       * The type of document to be created or null. When doctype is not null, its
       * {@link Node#ownerDocument} attribute is set to the document being created. Default is
       * `null`
       * @returns {Document}
       * A new {@link Document} object with its document element. If the NamespaceURI,
       * qualifiedName, and doctype are null, the returned {@link Document} is empty with no
       * document element.
       * @throws {DOMException}
       * With code:
       *
       * - `INVALID_CHARACTER_ERR`: Raised if the specified qualified name is not an XML name
       * according to {@link https://www.w3.org/TR/DOM-Level-3-Core/references.html#XML XML 1.0}.
       * - `NAMESPACE_ERR`: Raised if the qualifiedName is malformed, if the qualifiedName has a
       * prefix and the namespaceURI is null, or if the qualifiedName is null and the namespaceURI
       * is different from null, or if the qualifiedName has a prefix that is "xml" and the
       * namespaceURI is different from "{@link http://www.w3.org/XML/1998/namespace}"
       * {@link https://www.w3.org/TR/DOM-Level-3-Core/references.html#Namespaces XML Namespaces},
       * or if the DOM implementation does not support the "XML" feature but a non-null namespace
       * URI was provided, since namespaces were defined by XML.
       * - `WRONG_DOCUMENT_ERR`: Raised if doctype has already been used with a different document
       * or was created from a different implementation.
       * - `NOT_SUPPORTED_ERR`: May be raised if the implementation does not support the feature
       * "XML" and the language exposed through the Document does not support XML Namespaces (such
       * as {@link https://www.w3.org/TR/DOM-Level-3-Core/references.html#HTML40 HTML 4.01}).
       * @since DOM Level 2.
       * @see {@link #createHTMLDocument}
       * @see https://developer.mozilla.org/en-US/docs/Web/API/DOMImplementation/createDocument MDN
       * @see https://dom.spec.whatwg.org/#dom-domimplementation-createdocument DOM Living Standard
       * @see https://www.w3.org/TR/DOM-Level-3-Core/core.html#Level-2-Core-DOM-createDocument DOM
       *      Level 3 Core
       * @see https://www.w3.org/TR/DOM-Level-2-Core/core.html#Level-2-Core-DOM-createDocument DOM
       *      Level 2 Core (initial)
       */
      createDocument: function(namespaceURI, qualifiedName, doctype) {
        var contentType = MIME_TYPE.XML_APPLICATION;
        if (namespaceURI === NAMESPACE.HTML) {
          contentType = MIME_TYPE.XML_XHTML_APPLICATION;
        } else if (namespaceURI === NAMESPACE.SVG) {
          contentType = MIME_TYPE.XML_SVG_IMAGE;
        }
        var doc = new Document(PDC, { contentType });
        doc.implementation = this;
        doc.childNodes = new NodeList();
        doc.doctype = doctype || null;
        if (doctype) {
          doc.appendChild(doctype);
        }
        if (qualifiedName) {
          var root = doc.createElementNS(namespaceURI, qualifiedName);
          doc.appendChild(root);
        }
        return doc;
      },
      /**
       * Creates an empty DocumentType node. Entity declarations and notations are not made
       * available. Entity reference expansions and default attribute additions do not occur.
       *
       * **This behavior is slightly different from the one in the specs**:
       * - `encoding`, `mode`, `origin`, `url` fields are currently not declared.
       * - `publicId` and `systemId` contain the raw data including any possible quotes,
       *   so they can always be serialized back to the original value
       * - `internalSubset` contains the raw string between `[` and `]` if present,
       *   but is not parsed or validated in any form.
       *
       * @function DOMImplementation#createDocumentType
       * @param {string} qualifiedName
       * The {@link https://www.w3.org/TR/DOM-Level-3-Core/glossary.html#dt-qualifiedname qualified
       * name} of the document type to be created.
       * @param {string} [publicId]
       * The external subset public identifier. Stored verbatim including surrounding quotes.
       * When serialized with `requireWellFormed: true`, the serializer throws `InvalidStateError`
       * if the value is non-empty and does not match the XML `PubidLiteral` production
       * (W3C DOM Parsing §3.2.1.3; XML 1.0 production [12]). Creation-time validation is not
       * enforced — deferred to a future breaking release.
       * @param {string} [systemId]
       * The external subset system identifier. Stored verbatim including surrounding quotes.
       * When serialized with `requireWellFormed: true`, the serializer throws `InvalidStateError`
       * if the value is non-empty and does not match the XML `SystemLiteral` production
       * (W3C DOM Parsing §3.2.1.3; XML 1.0 production [11]). Creation-time validation is not
       * enforced — deferred to a future breaking release.
       * @param {string} [internalSubset]
       * The internal subset or an empty string if it is not present. Stored verbatim.
       * When serialized with `requireWellFormed: true`, the serializer throws `InvalidStateError`
       * if the value contains `"]>"`. Creation-time validation is not enforced.
       * @returns {DocumentType}
       * A new {@link DocumentType} node with {@link Node#ownerDocument} set to null.
       * @throws {DOMException}
       * With code:
       *
       * - `INVALID_CHARACTER_ERR`: Raised if the specified qualified name is not an XML name
       * according to {@link https://www.w3.org/TR/DOM-Level-3-Core/references.html#XML XML 1.0}.
       * - `NAMESPACE_ERR`: Raised if the qualifiedName is malformed.
       * - `NOT_SUPPORTED_ERR`: May be raised if the implementation does not support the feature
       * "XML" and the language exposed through the Document does not support XML Namespaces (such
       * as {@link https://www.w3.org/TR/DOM-Level-3-Core/references.html#HTML40 HTML 4.01}).
       * @since DOM Level 2.
       * @see https://developer.mozilla.org/en-US/docs/Web/API/DOMImplementation/createDocumentType
       *      MDN
       * @see https://dom.spec.whatwg.org/#dom-domimplementation-createdocumenttype DOM Living
       *      Standard
       * @see https://www.w3.org/TR/DOM-Level-3-Core/core.html#Level-3-Core-DOM-createDocType DOM
       *      Level 3 Core
       * @see https://www.w3.org/TR/DOM-Level-2-Core/core.html#Level-2-Core-DOM-createDocType DOM
       *      Level 2 Core
       * @see https://github.com/xmldom/xmldom/blob/master/CHANGELOG.md#050
       * @see https://www.w3.org/TR/DOM-Level-2-Core/#core-ID-Core-DocType-internalSubset
       * @prettierignore
       */
      createDocumentType: function(qualifiedName, publicId, systemId, internalSubset) {
        validateQualifiedName(qualifiedName);
        var node = new DocumentType(PDC);
        node.name = qualifiedName;
        node.nodeName = qualifiedName;
        node.publicId = publicId || "";
        node.systemId = systemId || "";
        node.internalSubset = internalSubset || "";
        node.childNodes = new NodeList();
        return node;
      },
      /**
       * Returns an HTML document, that might already have a basic DOM structure.
       *
       * __It behaves slightly different from the description in the living standard__:
       * - If the first argument is `false` no initial nodes are added (steps 3-7 in the specs are
       * omitted)
       * - `encoding`, `mode`, `origin`, `url` fields are currently not declared.
       *
       * @param {string | false} [title]
       * A string containing the title to give the new HTML document.
       * @returns {Document}
       * The HTML document.
       * @since WHATWG Living Standard.
       * @see {@link #createDocument}
       * @see https://dom.spec.whatwg.org/#dom-domimplementation-createhtmldocument
       * @see https://dom.spec.whatwg.org/#html-document
       */
      createHTMLDocument: function(title) {
        var doc = new Document(PDC, { contentType: MIME_TYPE.HTML });
        doc.implementation = this;
        doc.childNodes = new NodeList();
        if (title !== false) {
          doc.doctype = this.createDocumentType("html");
          doc.doctype.ownerDocument = doc;
          doc.appendChild(doc.doctype);
          var htmlNode = doc.createElement("html");
          doc.appendChild(htmlNode);
          var headNode = doc.createElement("head");
          htmlNode.appendChild(headNode);
          if (typeof title === "string") {
            var titleNode = doc.createElement("title");
            titleNode.appendChild(doc.createTextNode(title));
            headNode.appendChild(titleNode);
          }
          htmlNode.appendChild(doc.createElement("body"));
        }
        return doc;
      }
    };
    function Node(symbol) {
      checkSymbol(symbol);
    }
    Node.prototype = {
      /**
       * The first child of this node.
       *
       * @type {Node | null}
       */
      firstChild: null,
      /**
       * The last child of this node.
       *
       * @type {Node | null}
       */
      lastChild: null,
      /**
       * The previous sibling of this node.
       *
       * @type {Node | null}
       */
      previousSibling: null,
      /**
       * The next sibling of this node.
       *
       * @type {Node | null}
       */
      nextSibling: null,
      /**
       * The parent node of this node.
       *
       * @type {Node | null}
       */
      parentNode: null,
      /**
       * The parent element of this node.
       *
       * @type {Element | null}
       */
      get parentElement() {
        return this.parentNode && this.parentNode.nodeType === this.ELEMENT_NODE ? this.parentNode : null;
      },
      /**
       * The child nodes of this node.
       *
       * @type {NodeList}
       */
      childNodes: null,
      /**
       * The document object associated with this node.
       *
       * @type {Document | null}
       */
      ownerDocument: null,
      /**
       * The value of this node.
       *
       * @type {string | null}
       */
      nodeValue: null,
      /**
       * The namespace URI of this node.
       *
       * @type {string | null}
       */
      namespaceURI: null,
      /**
       * The prefix of the namespace for this node.
       *
       * @type {string | null}
       */
      prefix: null,
      /**
       * The local part of the qualified name of this node.
       *
       * @type {string | null}
       */
      localName: null,
      /**
       * The baseURI is currently always `about:blank`,
       * since that's what happens when you create a document from scratch.
       *
       * @type {'about:blank'}
       */
      baseURI: "about:blank",
      /**
       * Is true if this node is part of a document.
       *
       * @type {boolean}
       */
      get isConnected() {
        var rootNode = this.getRootNode();
        return rootNode && rootNode.nodeType === rootNode.DOCUMENT_NODE;
      },
      /**
       * Checks whether `other` is an inclusive descendant of this node.
       *
       * @param {Node | null | undefined} other
       * The node to check.
       * @returns {boolean}
       * True if `other` is an inclusive descendant of this node; false otherwise.
       * @see https://dom.spec.whatwg.org/#dom-node-contains
       */
      contains: function(other) {
        if (!other) return false;
        var parent = other;
        do {
          if (this === parent) return true;
          parent = parent.parentNode;
        } while (parent);
        return false;
      },
      /**
       * @typedef GetRootNodeOptions
       * @property {boolean} [composed=false]
       */
      /**
       * Searches for the root node of this node.
       *
       * **This behavior is slightly different from the in the specs**:
       * - ignores `options.composed`, since `ShadowRoot`s are unsupported, always returns root.
       *
       * @param {GetRootNodeOptions} [options]
       * @returns {Node}
       * Root node.
       * @see https://dom.spec.whatwg.org/#dom-node-getrootnode
       * @see https://dom.spec.whatwg.org/#concept-shadow-including-root
       */
      getRootNode: function(options) {
        var parent = this;
        do {
          if (!parent.parentNode) {
            return parent;
          }
          parent = parent.parentNode;
        } while (parent);
      },
      /**
       * Checks whether the given node is equal to this node.
       *
       * Two nodes are equal when they have the same type, defining characteristics (for the type),
       * and the same childNodes. The comparison is iterative to avoid stack overflows on
       * deeply-nested trees. Attribute nodes of each Element pair are also pushed onto the stack
       * and compared the same way.
       *
       * @param {Node} [otherNode]
       * @returns {boolean}
       * @see https://dom.spec.whatwg.org/#concept-node-equals
       * @see ../docs/walk-dom.md.
       */
      isEqualNode: function(otherNode) {
        if (!otherNode) return false;
        var stack = [{ node: this, other: otherNode }];
        while (stack.length > 0) {
          var pair = stack.pop();
          var node = pair.node;
          var other = pair.other;
          if (node.nodeType !== other.nodeType) return false;
          switch (node.nodeType) {
            case node.DOCUMENT_TYPE_NODE:
              if (node.name !== other.name) return false;
              if (node.publicId !== other.publicId) return false;
              if (node.systemId !== other.systemId) return false;
              break;
            case node.ELEMENT_NODE:
              if (node.namespaceURI !== other.namespaceURI) return false;
              if (node.prefix !== other.prefix) return false;
              if (node.localName !== other.localName) return false;
              if (node.attributes.length !== other.attributes.length) return false;
              for (var i2 = 0; i2 < node.attributes.length; i2++) {
                var attr = node.attributes.item(i2);
                var otherAttr = other.getAttributeNodeNS(attr.namespaceURI, attr.localName);
                if (!otherAttr) return false;
                stack.push({ node: attr, other: otherAttr });
              }
              break;
            case node.ATTRIBUTE_NODE:
              if (node.namespaceURI !== other.namespaceURI) return false;
              if (node.localName !== other.localName) return false;
              if (node.value !== other.value) return false;
              break;
            case node.PROCESSING_INSTRUCTION_NODE:
              if (node.target !== other.target || node.data !== other.data) return false;
              break;
            case node.TEXT_NODE:
            case node.CDATA_SECTION_NODE:
            case node.COMMENT_NODE:
              if (node.data !== other.data) return false;
              break;
          }
          if (node.childNodes.length !== other.childNodes.length) return false;
          for (var i2 = node.childNodes.length - 1; i2 >= 0; i2--) {
            stack.push({ node: node.childNodes[i2], other: other.childNodes[i2] });
          }
        }
        return true;
      },
      /**
       * Checks whether or not the given node is this node.
       *
       * @param {Node} [otherNode]
       */
      isSameNode: function(otherNode) {
        return this === otherNode;
      },
      /**
       * Inserts a node before a reference node as a child of this node.
       *
       * @param {Node} newChild
       * The new child node to be inserted.
       * @param {Node | null} refChild
       * The reference node before which newChild will be inserted.
       * @returns {Node}
       * The new child node successfully inserted.
       * @throws {DOMException}
       * Throws a DOMException if inserting the node would result in a DOM tree that is not
       * well-formed, or if `child` is provided but is not a child of `parent`.
       * See {@link _insertBefore} for more details.
       * @since Modified in DOM L2
       */
      insertBefore: function(newChild, refChild) {
        return _insertBefore(this, newChild, refChild);
      },
      /**
       * Replaces an old child node with a new child node within this node.
       *
       * @param {Node} newChild
       * The new node that is to replace the old node.
       * If it already exists in the DOM, it is removed from its original position.
       * @param {Node} oldChild
       * The existing child node to be replaced.
       * @returns {Node}
       * Returns the replaced child node.
       * @throws {DOMException}
       * Throws a DOMException if replacing the node would result in a DOM tree that is not
       * well-formed, or if `oldChild` is not a child of `this`.
       * This can also occur if the pre-replacement validity assertion fails.
       * See {@link _insertBefore}, {@link Node.removeChild}, and
       * {@link assertPreReplacementValidityInDocument} for more details.
       * @see https://dom.spec.whatwg.org/#concept-node-replace
       */
      replaceChild: function(newChild, oldChild) {
        _insertBefore(this, newChild, oldChild, assertPreReplacementValidityInDocument);
        if (oldChild) {
          this.removeChild(oldChild);
        }
      },
      /**
       * Removes an existing child node from this node.
       *
       * @param {Node} oldChild
       * The child node to be removed.
       * @returns {Node}
       * Returns the removed child node.
       * @throws {DOMException}
       * Throws a DOMException if `oldChild` is not a child of `this`.
       * See {@link _removeChild} for more details.
       */
      removeChild: function(oldChild) {
        return _removeChild(this, oldChild);
      },
      /**
       * Appends a child node to this node.
       *
       * @param {Node} newChild
       * The child node to be appended to this node.
       * If it already exists in the DOM, it is removed from its original position.
       * @returns {Node}
       * Returns the appended child node.
       * @throws {DOMException}
       * Throws a DOMException if appending the node would result in a DOM tree that is not
       * well-formed, or if `newChild` is not a valid Node.
       * See {@link insertBefore} for more details.
       */
      appendChild: function(newChild) {
        return this.insertBefore(newChild, null);
      },
      /**
       * Determines whether this node has any child nodes.
       *
       * @returns {boolean}
       * Returns true if this node has any child nodes, and false otherwise.
       */
      hasChildNodes: function() {
        return this.firstChild != null;
      },
      /**
       * Creates a copy of the calling node.
       *
       * @param {boolean} deep
       * If true, the contents of the node are recursively copied.
       * If false, only the node itself (and its attributes, if it is an element) are copied.
       * @returns {Node}
       * Returns the newly created copy of the node.
       * @throws {DOMException}
       * May throw a DOMException if operations within {@link Element#setAttributeNode} or
       * {@link Node#appendChild} (which are potentially invoked in this method) do not meet their
       * specific constraints.
       * @see {@link cloneNode}
       */
      cloneNode: function(deep) {
        return cloneNode(this.ownerDocument || this, this, deep);
      },
      /**
       * Puts the specified node and all of its subtree into a "normalized" form. In a normalized
       * subtree, no text nodes in the subtree are empty and there are no adjacent text nodes.
       *
       * Specifically, this method merges any adjacent text nodes (i.e., nodes for which `nodeType`
       * is `TEXT_NODE`) into a single node with the combined data. It also removes any empty text
       * nodes.
       *
       * This method iterativly traverses all child nodes to normalize all descendent nodes within
       * the subtree.
       *
       * @throws {DOMException}
       * May throw a DOMException if operations within removeChild or appendData (which are
       * potentially invoked in this method) do not meet their specific constraints.
       * @since Modified in DOM Level 2
       * @see {@link Node.removeChild}
       * @see {@link CharacterData.appendData}
       * @see ../docs/walk-dom.md.
       */
      normalize: function() {
        walkDOM(this, null, {
          enter: function(node) {
            var child = node.firstChild;
            while (child) {
              var next = child.nextSibling;
              if (next !== null && next.nodeType === TEXT_NODE && child.nodeType === TEXT_NODE) {
                var tail = [];
                var sibling = next;
                while (sibling !== null && sibling.nodeType === TEXT_NODE) {
                  tail.push(sibling.data);
                  sibling = sibling.nextSibling;
                }
                var removed = child.nextSibling;
                while (removed !== sibling) {
                  var following = removed.nextSibling;
                  removed.parentNode = null;
                  removed.previousSibling = null;
                  removed.nextSibling = null;
                  removed = following;
                }
                child.nextSibling = sibling;
                if (sibling !== null) {
                  sibling.previousSibling = child;
                } else {
                  node.lastChild = child;
                }
                child.appendData(tail.join(""));
                _onUpdateChild(node.ownerDocument, node);
                child = sibling;
              } else {
                child = next;
              }
            }
            return true;
          }
        });
      },
      /**
       * Checks whether the DOM implementation implements a specific feature and its version.
       *
       * @deprecated
       * Since `DOMImplementation.hasFeature` is deprecated and always returns true.
       * @param {string} feature
       * The package name of the feature to test. This is the same name that can be passed to the
       * method `hasFeature` on `DOMImplementation`.
       * @param {string} version
       * This is the version number of the package name to test.
       * @returns {boolean}
       * Returns true in all cases in the current implementation.
       * @since Introduced in DOM Level 2
       * @see {@link DOMImplementation.hasFeature}
       */
      isSupported: function(feature, version) {
        return this.ownerDocument.implementation.hasFeature(feature, version);
      },
      /**
       * Look up the prefix associated to the given namespace URI, starting from this node.
       * **The default namespace declarations are ignored by this method.**
       * See Namespace Prefix Lookup for details on the algorithm used by this method.
       *
       * **This behavior is different from the in the specs**:
       * - no node type specific handling
       * - uses the internal attribute _nsMap for resolving namespaces that is updated when changing attributes
       *
       * @param {string | null} namespaceURI
       * The namespace URI for which to find the associated prefix.
       * @returns {string | null}
       * The associated prefix, if found; otherwise, null.
       * @see https://www.w3.org/TR/DOM-Level-3-Core/core.html#Node3-lookupNamespacePrefix
       * @see https://www.w3.org/TR/DOM-Level-3-Core/namespaces-algorithms.html#lookupNamespacePrefixAlgo
       * @see https://dom.spec.whatwg.org/#dom-node-lookupprefix
       * @see https://github.com/xmldom/xmldom/issues/322
       * @prettierignore
       */
      lookupPrefix: function(namespaceURI) {
        var el = this;
        while (el) {
          var map = el._nsMap;
          if (map) {
            for (var n in map) {
              if (hasOwn(map, n) && map[n] === namespaceURI) {
                return n;
              }
            }
          }
          el = el.nodeType == ATTRIBUTE_NODE ? el.ownerDocument : el.parentNode;
        }
        return null;
      },
      /**
       * This function is used to look up the namespace URI associated with the given prefix,
       * starting from this node.
       *
       * **This behavior is different from the in the specs**:
       * - no node type specific handling
       * - uses the internal attribute _nsMap for resolving namespaces that is updated when changing attributes
       *
       * @param {string | null} prefix
       * The prefix for which to find the associated namespace URI.
       * @returns {string | null}
       * The associated namespace URI, if found; otherwise, null.
       * @since DOM Level 3
       * @see https://dom.spec.whatwg.org/#dom-node-lookupnamespaceuri
       * @see https://www.w3.org/TR/DOM-Level-3-Core/core.html#Node3-lookupNamespaceURI
       * @prettierignore
       */
      lookupNamespaceURI: function(prefix) {
        var el = this;
        while (el) {
          var map = el._nsMap;
          if (map) {
            if (hasOwn(map, prefix)) {
              return map[prefix];
            }
          }
          el = el.nodeType == ATTRIBUTE_NODE ? el.ownerDocument : el.parentNode;
        }
        return null;
      },
      /**
       * Determines whether the given namespace URI is the default namespace.
       *
       * The function works by looking up the prefix associated with the given namespace URI. If no
       * prefix is found (i.e., the namespace URI is not registered in the namespace map of this
       * node or any of its ancestors), it returns `true`, implying the namespace URI is considered
       * the default.
       *
       * **This behavior is different from the in the specs**:
       * - no node type specific handling
       * - uses the internal attribute _nsMap for resolving namespaces that is updated when changing attributes
       *
       * @param {string | null} namespaceURI
       * The namespace URI to be checked.
       * @returns {boolean}
       * Returns true if the given namespace URI is the default namespace, false otherwise.
       * @since DOM Level 3
       * @see https://www.w3.org/TR/DOM-Level-3-Core/core.html#Node3-isDefaultNamespace
       * @see https://dom.spec.whatwg.org/#dom-node-isdefaultnamespace
       * @prettierignore
       */
      isDefaultNamespace: function(namespaceURI) {
        var prefix = this.lookupPrefix(namespaceURI);
        return prefix == null;
      },
      /**
       * Compares the reference node with a node with regard to their position in the document and
       * according to the document order.
       *
       * @param {Node} other
       * The node to compare the reference node to.
       * @returns {number}
       * Returns how the node is positioned relatively to the reference node according to the
       * bitmask. 0 if reference node and given node are the same.
       * @since DOM Level 3
       * @see https://www.w3.org/TR/2004/REC-DOM-Level-3-Core-20040407/core.html#Node3-compare
       * @see https://dom.spec.whatwg.org/#dom-node-comparedocumentposition
       */
      compareDocumentPosition: function(other) {
        if (this === other) return 0;
        var node1 = other;
        var node2 = this;
        var attr1 = null;
        var attr2 = null;
        if (node1 instanceof Attr2) {
          attr1 = node1;
          node1 = attr1.ownerElement;
        }
        if (node2 instanceof Attr2) {
          attr2 = node2;
          node2 = attr2.ownerElement;
          if (attr1 && node1 && node2 === node1) {
            for (var i2 = 0, attr; attr = node2.attributes[i2]; i2++) {
              if (attr === attr1)
                return DocumentPosition.DOCUMENT_POSITION_IMPLEMENTATION_SPECIFIC + DocumentPosition.DOCUMENT_POSITION_PRECEDING;
              if (attr === attr2)
                return DocumentPosition.DOCUMENT_POSITION_IMPLEMENTATION_SPECIFIC + DocumentPosition.DOCUMENT_POSITION_FOLLOWING;
            }
          }
        }
        if (!node1 || !node2 || node2.ownerDocument !== node1.ownerDocument) {
          return DocumentPosition.DOCUMENT_POSITION_DISCONNECTED + DocumentPosition.DOCUMENT_POSITION_IMPLEMENTATION_SPECIFIC + (docGUID(node2.ownerDocument) > docGUID(node1.ownerDocument) ? DocumentPosition.DOCUMENT_POSITION_FOLLOWING : DocumentPosition.DOCUMENT_POSITION_PRECEDING);
        }
        if (attr2 && node1 === node2) {
          return DocumentPosition.DOCUMENT_POSITION_CONTAINS + DocumentPosition.DOCUMENT_POSITION_PRECEDING;
        }
        if (attr1 && node1 === node2) {
          return DocumentPosition.DOCUMENT_POSITION_CONTAINED_BY + DocumentPosition.DOCUMENT_POSITION_FOLLOWING;
        }
        var chain1 = [];
        var ancestor1 = node1.parentNode;
        while (ancestor1) {
          if (!attr2 && ancestor1 === node2) {
            return DocumentPosition.DOCUMENT_POSITION_CONTAINED_BY + DocumentPosition.DOCUMENT_POSITION_FOLLOWING;
          }
          chain1.push(ancestor1);
          ancestor1 = ancestor1.parentNode;
        }
        chain1.reverse();
        var chain2 = [];
        var ancestor2 = node2.parentNode;
        while (ancestor2) {
          if (!attr1 && ancestor2 === node1) {
            return DocumentPosition.DOCUMENT_POSITION_CONTAINS + DocumentPosition.DOCUMENT_POSITION_PRECEDING;
          }
          chain2.push(ancestor2);
          ancestor2 = ancestor2.parentNode;
        }
        chain2.reverse();
        var ca = commonAncestor(chain1, chain2);
        for (var n in ca.childNodes) {
          var child = ca.childNodes[n];
          if (child === node2) return DocumentPosition.DOCUMENT_POSITION_FOLLOWING;
          if (child === node1) return DocumentPosition.DOCUMENT_POSITION_PRECEDING;
          if (chain2.indexOf(child) >= 0) return DocumentPosition.DOCUMENT_POSITION_FOLLOWING;
          if (chain1.indexOf(child) >= 0) return DocumentPosition.DOCUMENT_POSITION_PRECEDING;
        }
        return 0;
      }
    };
    function _xmlEncoder(c) {
      return c == "<" && "&lt;" || c == ">" && "&gt;" || c == "&" && "&amp;" || c == '"' && "&quot;" || "&#" + c.charCodeAt() + ";";
    }
    copy(NodeType, Node);
    copy(NodeType, Node.prototype);
    copy(DocumentPosition, Node);
    copy(DocumentPosition, Node.prototype);
    function _visitNode(node, callback) {
      walkDOM(node, null, {
        enter: function(n) {
          return callback(n) ? walkDOM.STOP : true;
        }
      });
    }
    function walkDOM(node, context, callbacks) {
      var stack = [{ node, context, phase: walkDOM.ENTER }];
      while (stack.length > 0) {
        var frame = stack.pop();
        if (frame.phase === walkDOM.ENTER) {
          var childContext = callbacks.enter(frame.node, frame.context);
          if (childContext === walkDOM.STOP) {
            return walkDOM.STOP;
          }
          stack.push({ node: frame.node, context: childContext, phase: walkDOM.EXIT });
          if (childContext === null || childContext === void 0) {
            continue;
          }
          var child = frame.node.lastChild;
          while (child) {
            stack.push({ node: child, context: childContext, phase: walkDOM.ENTER });
            child = child.previousSibling;
          }
        } else {
          if (callbacks.exit) {
            callbacks.exit(frame.node, frame.context);
          }
        }
      }
    }
    walkDOM.STOP = /* @__PURE__ */ Symbol("walkDOM.STOP");
    walkDOM.ENTER = 0;
    walkDOM.EXIT = 1;
    function Document(symbol, options) {
      checkSymbol(symbol);
      var opt = options || {};
      this.ownerDocument = this;
      this.contentType = opt.contentType || MIME_TYPE.XML_APPLICATION;
      this.type = isHTMLMimeType(this.contentType) ? "html" : "xml";
    }
    function _onAddAttribute(doc, el, newAttr) {
      doc && doc._inc++;
      var ns = newAttr.namespaceURI;
      if (ns === NAMESPACE.XMLNS) {
        el._nsMap[newAttr.prefix ? newAttr.localName : ""] = newAttr.value;
      }
    }
    function _onRemoveAttribute(doc, el, newAttr, remove) {
      doc && doc._inc++;
      var ns = newAttr.namespaceURI;
      if (ns === NAMESPACE.XMLNS) {
        delete el._nsMap[newAttr.prefix ? newAttr.localName : ""];
      }
    }
    function _onUpdateChild(doc, parent, newChild) {
      if (doc && doc._inc) {
        doc._inc++;
        var childNodes = parent.childNodes;
        if (newChild && !newChild.nextSibling) {
          childNodes[childNodes.length++] = newChild;
        } else {
          var child = parent.firstChild;
          var i2 = 0;
          while (child) {
            childNodes[i2++] = child;
            child = child.nextSibling;
          }
          childNodes.length = i2;
          delete childNodes[childNodes.length];
        }
      }
    }
    function _removeChild(parentNode, child) {
      if (parentNode !== child.parentNode) {
        throw new DOMException(DOMException.NOT_FOUND_ERR, "child's parent is not parent");
      }
      var oldPreviousSibling = child.previousSibling;
      var oldNextSibling = child.nextSibling;
      if (oldPreviousSibling) {
        oldPreviousSibling.nextSibling = oldNextSibling;
      } else {
        parentNode.firstChild = oldNextSibling;
      }
      if (oldNextSibling) {
        oldNextSibling.previousSibling = oldPreviousSibling;
      } else {
        parentNode.lastChild = oldPreviousSibling;
      }
      _onUpdateChild(parentNode.ownerDocument, parentNode);
      child.parentNode = null;
      child.previousSibling = null;
      child.nextSibling = null;
      return child;
    }
    function hasValidParentNodeType(node) {
      return node && (node.nodeType === Node.DOCUMENT_NODE || node.nodeType === Node.DOCUMENT_FRAGMENT_NODE || node.nodeType === Node.ELEMENT_NODE);
    }
    function hasInsertableNodeType(node) {
      return node && (node.nodeType === Node.CDATA_SECTION_NODE || node.nodeType === Node.COMMENT_NODE || node.nodeType === Node.DOCUMENT_FRAGMENT_NODE || node.nodeType === Node.DOCUMENT_TYPE_NODE || node.nodeType === Node.ELEMENT_NODE || node.nodeType === Node.PROCESSING_INSTRUCTION_NODE || node.nodeType === Node.TEXT_NODE);
    }
    function isDocTypeNode(node) {
      return node && node.nodeType === Node.DOCUMENT_TYPE_NODE;
    }
    function isElementNode(node) {
      return node && node.nodeType === Node.ELEMENT_NODE;
    }
    function isTextNode(node) {
      return node && node.nodeType === Node.TEXT_NODE;
    }
    function isElementInsertionPossible(doc, child) {
      var parentChildNodes = doc.childNodes || [];
      if (find(parentChildNodes, isElementNode) || isDocTypeNode(child)) {
        return false;
      }
      var docTypeNode = find(parentChildNodes, isDocTypeNode);
      return !(child && docTypeNode && parentChildNodes.indexOf(docTypeNode) > parentChildNodes.indexOf(child));
    }
    function isElementReplacementPossible(doc, child) {
      var parentChildNodes = doc.childNodes || [];
      function hasElementChildThatIsNotChild(node) {
        return isElementNode(node) && node !== child;
      }
      if (find(parentChildNodes, hasElementChildThatIsNotChild)) {
        return false;
      }
      var docTypeNode = find(parentChildNodes, isDocTypeNode);
      return !(child && docTypeNode && parentChildNodes.indexOf(docTypeNode) > parentChildNodes.indexOf(child));
    }
    function assertPreInsertionValidity1to5(parent, node, child) {
      if (!hasValidParentNodeType(parent)) {
        throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "Unexpected parent node type " + parent.nodeType);
      }
      if (child && child.parentNode !== parent) {
        throw new DOMException(DOMException.NOT_FOUND_ERR, "child not in parent");
      }
      if (
        // 4. If `node` is not a DocumentFragment, DocumentType, Element, or CharacterData node, then throw a "HierarchyRequestError" DOMException.
        !hasInsertableNodeType(node) || // 5. If either `node` is a Text node and `parent` is a document,
        // the sax parser currently adds top level text nodes, this will be fixed in 0.9.0
        // || (node.nodeType === Node.TEXT_NODE && parent.nodeType === Node.DOCUMENT_NODE)
        // or `node` is a doctype and `parent` is not a document, then throw a "HierarchyRequestError" DOMException.
        isDocTypeNode(node) && parent.nodeType !== Node.DOCUMENT_NODE
      ) {
        throw new DOMException(
          DOMException.HIERARCHY_REQUEST_ERR,
          "Unexpected node type " + node.nodeType + " for parent node type " + parent.nodeType
        );
      }
    }
    function assertPreInsertionValidityInDocument(parent, node, child) {
      var parentChildNodes = parent.childNodes || [];
      var nodeChildNodes = node.childNodes || [];
      if (node.nodeType === Node.DOCUMENT_FRAGMENT_NODE) {
        var nodeChildElements = nodeChildNodes.filter(isElementNode);
        if (nodeChildElements.length > 1 || find(nodeChildNodes, isTextNode)) {
          throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "More than one element or text in fragment");
        }
        if (nodeChildElements.length === 1 && !isElementInsertionPossible(parent, child)) {
          throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "Element in fragment can not be inserted before doctype");
        }
      }
      if (isElementNode(node)) {
        if (!isElementInsertionPossible(parent, child)) {
          throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "Only one element can be added and only after doctype");
        }
      }
      if (isDocTypeNode(node)) {
        if (find(parentChildNodes, isDocTypeNode)) {
          throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "Only one doctype is allowed");
        }
        var parentElementChild = find(parentChildNodes, isElementNode);
        if (child && parentChildNodes.indexOf(parentElementChild) < parentChildNodes.indexOf(child)) {
          throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "Doctype can only be inserted before an element");
        }
        if (!child && parentElementChild) {
          throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "Doctype can not be appended since element is present");
        }
      }
    }
    function assertPreReplacementValidityInDocument(parent, node, child) {
      var parentChildNodes = parent.childNodes || [];
      var nodeChildNodes = node.childNodes || [];
      if (node.nodeType === Node.DOCUMENT_FRAGMENT_NODE) {
        var nodeChildElements = nodeChildNodes.filter(isElementNode);
        if (nodeChildElements.length > 1 || find(nodeChildNodes, isTextNode)) {
          throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "More than one element or text in fragment");
        }
        if (nodeChildElements.length === 1 && !isElementReplacementPossible(parent, child)) {
          throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "Element in fragment can not be inserted before doctype");
        }
      }
      if (isElementNode(node)) {
        if (!isElementReplacementPossible(parent, child)) {
          throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "Only one element can be added and only after doctype");
        }
      }
      if (isDocTypeNode(node)) {
        let hasDoctypeChildThatIsNotChild = function(node2) {
          return isDocTypeNode(node2) && node2 !== child;
        };
        if (find(parentChildNodes, hasDoctypeChildThatIsNotChild)) {
          throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "Only one doctype is allowed");
        }
        var parentElementChild = find(parentChildNodes, isElementNode);
        if (child && parentChildNodes.indexOf(parentElementChild) < parentChildNodes.indexOf(child)) {
          throw new DOMException(DOMException.HIERARCHY_REQUEST_ERR, "Doctype can only be inserted before an element");
        }
      }
    }
    function _insertBefore(parent, node, child, _inDocumentAssertion) {
      assertPreInsertionValidity1to5(parent, node, child);
      if (parent.nodeType === Node.DOCUMENT_NODE) {
        (_inDocumentAssertion || assertPreInsertionValidityInDocument)(parent, node, child);
      }
      var cp = node.parentNode;
      if (cp) {
        cp.removeChild(node);
      }
      if (node.nodeType === DOCUMENT_FRAGMENT_NODE) {
        var newFirst = node.firstChild;
        if (newFirst == null) {
          return node;
        }
        var newLast = node.lastChild;
      } else {
        newFirst = newLast = node;
      }
      var pre = child ? child.previousSibling : parent.lastChild;
      newFirst.previousSibling = pre;
      newLast.nextSibling = child;
      if (pre) {
        pre.nextSibling = newFirst;
      } else {
        parent.firstChild = newFirst;
      }
      if (child == null) {
        parent.lastChild = newLast;
      } else {
        child.previousSibling = newLast;
      }
      do {
        newFirst.parentNode = parent;
      } while (newFirst !== newLast && (newFirst = newFirst.nextSibling));
      _onUpdateChild(parent.ownerDocument || parent, parent, node);
      if (node.nodeType == DOCUMENT_FRAGMENT_NODE) {
        node.firstChild = node.lastChild = null;
      }
      return node;
    }
    Document.prototype = {
      /**
       * The implementation that created this document.
       *
       * @type DOMImplementation
       * @readonly
       */
      implementation: null,
      nodeName: "#document",
      nodeType: DOCUMENT_NODE,
      /**
       * The DocumentType node of the document.
       *
       * @type DocumentType
       * @readonly
       */
      doctype: null,
      documentElement: null,
      _inc: 1,
      insertBefore: function(newChild, refChild) {
        if (newChild.nodeType === DOCUMENT_FRAGMENT_NODE) {
          var child = newChild.firstChild;
          while (child) {
            var next = child.nextSibling;
            this.insertBefore(child, refChild);
            child = next;
          }
          return newChild;
        }
        _insertBefore(this, newChild, refChild);
        newChild.ownerDocument = this;
        if (this.documentElement === null && newChild.nodeType === ELEMENT_NODE) {
          this.documentElement = newChild;
        }
        return newChild;
      },
      removeChild: function(oldChild) {
        var removed = _removeChild(this, oldChild);
        if (removed === this.documentElement) {
          this.documentElement = null;
        }
        return removed;
      },
      replaceChild: function(newChild, oldChild) {
        _insertBefore(this, newChild, oldChild, assertPreReplacementValidityInDocument);
        newChild.ownerDocument = this;
        if (oldChild) {
          this.removeChild(oldChild);
        }
        if (isElementNode(newChild)) {
          this.documentElement = newChild;
        }
      },
      /**
       * Imports a node from another document into this document, creating a new copy owned by this
       * document. The source node and its subtree are not modified.
       *
       * @param {Node} importedNode
       * The node to import.
       * @param {boolean} deep
       * If true, the contents of the node are recursively imported.
       * If false, only the node itself (and its attributes, if it is an element) are imported.
       * @returns {Node}
       * Returns the newly created import of the node.
       * @see {@link importNode}
       * @see {@link https://dom.spec.whatwg.org/#dom-document-importnode}
       */
      importNode: function(importedNode, deep) {
        return importNode(this, importedNode, deep);
      },
      // Introduced in DOM Level 2:
      getElementById: function(id) {
        var rtv = null;
        _visitNode(this.documentElement, function(node) {
          if (node.nodeType == ELEMENT_NODE) {
            if (node.getAttribute("id") == id) {
              rtv = node;
              return true;
            }
          }
        });
        return rtv;
      },
      /**
       * Creates a new `Element` that is owned by this `Document`.
       * In HTML Documents `localName` is the lower cased `tagName`,
       * otherwise no transformation is being applied.
       * When `contentType` implies the HTML namespace, it will be set as `namespaceURI`.
       *
       * __This implementation differs from the specification:__ - The provided name is not checked
       * against the `Name` production,
       * so no related error will be thrown.
       * - There is no interface `HTMLElement`, it is always an `Element`.
       * - There is no support for a second argument to indicate using custom elements.
       *
       * @param {string} tagName
       * @returns {Element}
       * @see https://developer.mozilla.org/en-US/docs/Web/API/Document/createElement
       * @see https://dom.spec.whatwg.org/#dom-document-createelement
       * @see https://dom.spec.whatwg.org/#concept-create-element
       */
      createElement: function(tagName) {
        var node = new Element(PDC);
        node.ownerDocument = this;
        if (this.type === "html") {
          tagName = tagName.toLowerCase();
        }
        if (hasDefaultHTMLNamespace(this.contentType)) {
          node.namespaceURI = NAMESPACE.HTML;
        }
        node.nodeName = tagName;
        node.tagName = tagName;
        node.localName = tagName;
        node.childNodes = new NodeList();
        var attrs = node.attributes = new NamedNodeMap();
        attrs._ownerElement = node;
        return node;
      },
      /**
       * @returns {DocumentFragment}
       */
      createDocumentFragment: function() {
        var node = new DocumentFragment(PDC);
        node.ownerDocument = this;
        node.childNodes = new NodeList();
        return node;
      },
      /**
       * @param {string} data
       * @returns {Text}
       */
      createTextNode: function(data) {
        var node = new Text(PDC);
        node.ownerDocument = this;
        node.childNodes = new NodeList();
        node.appendData(data);
        return node;
      },
      /**
       * @param {string} data
       * @returns {Comment}
       * @see https://dom.spec.whatwg.org/#dom-document-createcomment
       * @see https://www.w3.org/TR/xml/#NT-Comment XML 1.0 production [15]
       * @see https://www.w3.org/TR/DOM-Parsing/#dfn-concept-serialize-xml §3.2.1.3
       *
       *      Note: no validation is performed at creation time. When the resulting document is
       *      serialized with `requireWellFormed: true`, the serializer throws `InvalidStateError`
       *      if the comment data contains `--` anywhere, ends with `-`, or contains characters
       *      outside the XML Char production (W3C DOM Parsing §3.2.1.3). Without that option the
       *      data is emitted verbatim.
       */
      createComment: function(data) {
        var node = new Comment(PDC);
        node.ownerDocument = this;
        node.childNodes = new NodeList();
        node.appendData(data);
        return node;
      },
      /**
       * Returns a new CDATASection node whose data is `data`.
       *
       * __This implementation differs from the specification:__ - calling this method on an HTML
       * document does not throw `NotSupportedError`.
       *
       * @param {string} data
       * @returns {CDATASection}
       * @throws {DOMException}
       * With code `INVALID_CHARACTER_ERR` if `data` contains `"]]>"`.
       * @see https://developer.mozilla.org/en-US/docs/Web/API/Document/createCDATASection
       * @see https://dom.spec.whatwg.org/#dom-document-createcdatasection
       */
      createCDATASection: function(data) {
        if (data.indexOf("]]>") !== -1) {
          throw new DOMException(DOMException.INVALID_CHARACTER_ERR, 'data contains "]]>"');
        }
        var node = new CDATASection(PDC);
        node.ownerDocument = this;
        node.childNodes = new NodeList();
        node.appendData(data);
        return node;
      },
      /**
       * Returns a ProcessingInstruction node whose target is target and data is data.
       *
       * __This behavior is slightly different from the in the specs__:
       * - it does not do any input validation on the arguments and doesn't throw
       * "InvalidCharacterError".
       *
       * Note: When the resulting document is serialized with `requireWellFormed: true`, the
       * serializer throws `InvalidStateError` if `.target` is not a valid XML `NCName` (a `Name`
       * with no colon) or is an ASCII case-insensitive match for `"xml"`, or if `.data` contains
       * `?>` or characters outside the XML Char production (W3C DOM Parsing §3.2.1.7). Without that
       * option the target and data are emitted verbatim.
       *
       * @param {string} target
       * @param {string} data
       * @returns {ProcessingInstruction}
       * @see https://developer.mozilla.org/docs/Web/API/Document/createProcessingInstruction
       * @see https://dom.spec.whatwg.org/#dom-document-createprocessinginstruction
       * @see https://www.w3.org/TR/DOM-Parsing/#dfn-concept-serialize-xml §3.2.1.7
       */
      createProcessingInstruction: function(target, data) {
        var node = new ProcessingInstruction(PDC);
        node.ownerDocument = this;
        node.childNodes = new NodeList();
        node.nodeName = node.target = target;
        node.nodeValue = node.data = data;
        return node;
      },
      /**
       * Creates an `Attr` node that is owned by this document.
       * In HTML Documents `localName` is the lower cased `name`,
       * otherwise no transformation is being applied.
       *
       * __This implementation differs from the specification:__ - The provided name is not checked
       * against the `Name` production,
       * so no related error will be thrown.
       *
       * @param {string} name
       * @returns {Attr}
       * @see https://developer.mozilla.org/en-US/docs/Web/API/Document/createAttribute
       * @see https://dom.spec.whatwg.org/#dom-document-createattribute
       */
      createAttribute: function(name) {
        if (!g.QName_exact.test(name)) {
          throw new DOMException(DOMException.INVALID_CHARACTER_ERR, 'invalid character in name "' + name + '"');
        }
        if (this.type === "html") {
          name = name.toLowerCase();
        }
        return this._createAttribute(name);
      },
      _createAttribute: function(name) {
        var node = new Attr2(PDC);
        node.ownerDocument = this;
        node.childNodes = new NodeList();
        node.name = name;
        node.nodeName = name;
        node.localName = name;
        node.specified = true;
        return node;
      },
      /**
       * Creates an EntityReference object.
       * The current implementation does not fill the `childNodes` with those of the corresponding
       * `Entity`
       *
       * The `name` is validated against the XML `Name` production at creation time; an invalid name
       * throws `InvalidCharacterError`. When the resulting node is serialized with
       * `requireWellFormed: true`, the serializer re-validates `nodeName` against the XML `Name`
       * production and throws `InvalidStateError` if a later `nodeName` mutation made it invalid;
       * without that option the name is emitted verbatim.
       *
       * __This implementation differs from the specification:__ xmldom does not expand entities —
       * the parser resolves entity references inline and never constructs `EntityReference` nodes,
       * so this method is the only producer.
       *
       * @deprecated
       * In DOM Level 4.
       * @param {string} name
       * The name of the entity to reference. No namespace well-formedness checks are performed.
       * @returns {EntityReference}
       * @throws {DOMException}
       * With code `INVALID_CHARACTER_ERR` when `name` is not a valid XML `Name`.
       * @throws {DOMException}
       * with code `NOT_SUPPORTED_ERR` when the document is of type `html`
       * @see https://www.w3.org/TR/DOM-Level-3-Core/core.html#ID-392B75AE
       */
      createEntityReference: function(name) {
        if (!g.Name_exact.test(name)) {
          throw new DOMException(DOMException.INVALID_CHARACTER_ERR, 'not a valid xml name "' + name + '"');
        }
        if (this.type === "html") {
          throw new DOMException("document is an html document", DOMExceptionName.NotSupportedError);
        }
        var node = new EntityReference(PDC);
        node.ownerDocument = this;
        node.childNodes = new NodeList();
        node.nodeName = name;
        return node;
      },
      // Introduced in DOM Level 2:
      /**
       * @param {string} namespaceURI
       * @param {string} qualifiedName
       * @returns {Element}
       */
      createElementNS: function(namespaceURI, qualifiedName) {
        var validated = validateAndExtract(namespaceURI, qualifiedName);
        var node = new Element(PDC);
        var attrs = node.attributes = new NamedNodeMap();
        node.childNodes = new NodeList();
        node.ownerDocument = this;
        node.nodeName = qualifiedName;
        node.tagName = qualifiedName;
        node.namespaceURI = validated[0];
        node.prefix = validated[1];
        node.localName = validated[2];
        attrs._ownerElement = node;
        return node;
      },
      // Introduced in DOM Level 2:
      /**
       * @param {string} namespaceURI
       * @param {string} qualifiedName
       * @returns {Attr}
       */
      createAttributeNS: function(namespaceURI, qualifiedName) {
        var validated = validateAndExtract(namespaceURI, qualifiedName);
        var node = new Attr2(PDC);
        node.ownerDocument = this;
        node.childNodes = new NodeList();
        node.nodeName = qualifiedName;
        node.name = qualifiedName;
        node.specified = true;
        node.namespaceURI = validated[0];
        node.prefix = validated[1];
        node.localName = validated[2];
        return node;
      }
    };
    _extends(Document, Node);
    function Element(symbol) {
      checkSymbol(symbol);
      this._nsMap = /* @__PURE__ */ Object.create(null);
    }
    Element.prototype = {
      nodeType: ELEMENT_NODE,
      /**
       * The attributes of this element.
       *
       * @type {NamedNodeMap | null}
       */
      attributes: null,
      getQualifiedName: function() {
        return this.prefix ? this.prefix + ":" + this.localName : this.localName;
      },
      _isInHTMLDocumentAndNamespace: function() {
        return this.ownerDocument.type === "html" && this.namespaceURI === NAMESPACE.HTML;
      },
      /**
       * Implementaton of Level2 Core function hasAttributes.
       *
       * @returns {boolean}
       * True if attribute list is not empty.
       * @see https://www.w3.org/TR/DOM-Level-2-Core/#core-ID-NodeHasAttrs
       */
      hasAttributes: function() {
        return !!(this.attributes && this.attributes.length);
      },
      hasAttribute: function(name) {
        return !!this.getAttributeNode(name);
      },
      /**
       * Returns element’s first attribute whose qualified name is `name`, and `null`
       * if there is no such attribute.
       *
       * @param {string} name
       * @returns {string | null}
       */
      getAttribute: function(name) {
        var attr = this.getAttributeNode(name);
        return attr ? attr.value : null;
      },
      getAttributeNode: function(name) {
        if (this._isInHTMLDocumentAndNamespace()) {
          name = name.toLowerCase();
        }
        return this.attributes.getNamedItem(name);
      },
      /**
       * Sets the value of element’s first attribute whose qualified name is qualifiedName to value.
       *
       * @param {string} name
       * @param {string} value
       */
      setAttribute: function(name, value) {
        if (this._isInHTMLDocumentAndNamespace()) {
          name = name.toLowerCase();
        }
        var attr = this.getAttributeNode(name);
        if (attr) {
          attr.value = attr.nodeValue = "" + value;
        } else {
          attr = this.ownerDocument._createAttribute(name);
          attr.value = attr.nodeValue = "" + value;
          this.setAttributeNode(attr);
        }
      },
      removeAttribute: function(name) {
        var attr = this.getAttributeNode(name);
        attr && this.removeAttributeNode(attr);
      },
      setAttributeNode: function(newAttr) {
        return this.attributes.setNamedItem(newAttr);
      },
      setAttributeNodeNS: function(newAttr) {
        return this.attributes.setNamedItemNS(newAttr);
      },
      removeAttributeNode: function(oldAttr) {
        return this.attributes.removeNamedItem(oldAttr.nodeName);
      },
      //get real attribute name,and remove it by removeAttributeNode
      removeAttributeNS: function(namespaceURI, localName) {
        var old = this.getAttributeNodeNS(namespaceURI, localName);
        old && this.removeAttributeNode(old);
      },
      hasAttributeNS: function(namespaceURI, localName) {
        return this.getAttributeNodeNS(namespaceURI, localName) != null;
      },
      /**
       * Returns element’s attribute whose namespace is `namespaceURI` and local name is
       * `localName`,
       * or `null` if there is no such attribute.
       *
       * @param {string} namespaceURI
       * @param {string} localName
       * @returns {string | null}
       */
      getAttributeNS: function(namespaceURI, localName) {
        var attr = this.getAttributeNodeNS(namespaceURI, localName);
        return attr ? attr.value : null;
      },
      /**
       * Sets the value of element’s attribute whose namespace is `namespaceURI` and local name is
       * `localName` to value.
       *
       * @param {string} namespaceURI
       * @param {string} qualifiedName
       * @param {string} value
       * @see https://dom.spec.whatwg.org/#dom-element-setattributens
       */
      setAttributeNS: function(namespaceURI, qualifiedName, value) {
        var validated = validateAndExtract(namespaceURI, qualifiedName);
        var localName = validated[2];
        var attr = this.getAttributeNodeNS(namespaceURI, localName);
        if (attr) {
          attr.value = attr.nodeValue = "" + value;
        } else {
          attr = this.ownerDocument.createAttributeNS(namespaceURI, qualifiedName);
          attr.value = attr.nodeValue = "" + value;
          this.setAttributeNode(attr);
        }
      },
      getAttributeNodeNS: function(namespaceURI, localName) {
        return this.attributes.getNamedItemNS(namespaceURI, localName);
      },
      /**
       * Returns a LiveNodeList of all child elements which have **all** of the given class name(s).
       *
       * Returns an empty list if `classNames` is an empty string or only contains HTML white space
       * characters.
       *
       * Warning: This returns a live LiveNodeList.
       * Changes in the DOM will reflect in the array as the changes occur.
       * If an element selected by this array no longer qualifies for the selector,
       * it will automatically be removed. Be aware of this for iteration purposes.
       *
       * @param {string} classNames
       * Is a string representing the class name(s) to match; multiple class names are separated by
       * (ASCII-)whitespace.
       * @see https://developer.mozilla.org/en-US/docs/Web/API/Element/getElementsByClassName
       * @see https://developer.mozilla.org/en-US/docs/Web/API/Document/getElementsByClassName
       * @see https://dom.spec.whatwg.org/#concept-getelementsbyclassname
       */
      getElementsByClassName: function(classNames) {
        var classNamesSet = toOrderedSet(classNames);
        return new LiveNodeList(this, function(base) {
          var ls = [];
          if (classNamesSet.length > 0) {
            _visitNode(base, function(node) {
              if (node !== base && node.nodeType === ELEMENT_NODE) {
                var nodeClassNames = node.getAttribute("class");
                if (nodeClassNames) {
                  var matches = classNames === nodeClassNames;
                  if (!matches) {
                    var nodeClassNamesSet = toOrderedSet(nodeClassNames);
                    matches = classNamesSet.every(arrayIncludes(nodeClassNamesSet));
                  }
                  if (matches) {
                    ls.push(node);
                  }
                }
              }
            });
          }
          return ls;
        });
      },
      /**
       * Returns a LiveNodeList of elements with the given qualifiedName.
       * Searching for all descendants can be done by passing `*` as `qualifiedName`.
       *
       * All descendants of the specified element are searched, but not the element itself.
       * The returned list is live, which means it updates itself with the DOM tree automatically.
       * Therefore, there is no need to call `Element.getElementsByTagName()`
       * with the same element and arguments repeatedly if the DOM changes in between calls.
       *
       * When called on an HTML element in an HTML document,
       * `getElementsByTagName` lower-cases the argument before searching for it.
       * This is undesirable when trying to match camel-cased SVG elements (such as
       * `<linearGradient>`) in an HTML document.
       * Instead, use `Element.getElementsByTagNameNS()`,
       * which preserves the capitalization of the tag name.
       *
       * `Element.getElementsByTagName` is similar to `Document.getElementsByTagName()`,
       * except that it only searches for elements that are descendants of the specified element.
       *
       * @param {string} qualifiedName
       * @returns {LiveNodeList}
       * @see https://developer.mozilla.org/en-US/docs/Web/API/Element/getElementsByTagName
       * @see https://dom.spec.whatwg.org/#concept-getelementsbytagname
       */
      getElementsByTagName: function(qualifiedName) {
        var isHTMLDocument = (this.nodeType === DOCUMENT_NODE ? this : this.ownerDocument).type === "html";
        var lowerQualifiedName = qualifiedName.toLowerCase();
        return new LiveNodeList(this, function(base) {
          var ls = [];
          _visitNode(base, function(node) {
            if (node === base || node.nodeType !== ELEMENT_NODE) {
              return;
            }
            if (qualifiedName === "*") {
              ls.push(node);
            } else {
              var nodeQualifiedName = node.getQualifiedName();
              var matchingQName = isHTMLDocument && node.namespaceURI === NAMESPACE.HTML ? lowerQualifiedName : qualifiedName;
              if (nodeQualifiedName === matchingQName) {
                ls.push(node);
              }
            }
          });
          return ls;
        });
      },
      getElementsByTagNameNS: function(namespaceURI, localName) {
        return new LiveNodeList(this, function(base) {
          var ls = [];
          _visitNode(base, function(node) {
            if (node !== base && node.nodeType === ELEMENT_NODE && (namespaceURI === "*" || node.namespaceURI === namespaceURI) && (localName === "*" || node.localName == localName)) {
              ls.push(node);
            }
          });
          return ls;
        });
      }
    };
    Document.prototype.getElementsByClassName = Element.prototype.getElementsByClassName;
    Document.prototype.getElementsByTagName = Element.prototype.getElementsByTagName;
    Document.prototype.getElementsByTagNameNS = Element.prototype.getElementsByTagNameNS;
    _extends(Element, Node);
    function Attr2(symbol) {
      checkSymbol(symbol);
      this.namespaceURI = null;
      this.prefix = null;
      this.ownerElement = null;
    }
    Attr2.prototype.nodeType = ATTRIBUTE_NODE;
    _extends(Attr2, Node);
    function CharacterData(symbol) {
      checkSymbol(symbol);
    }
    CharacterData.prototype = {
      data: "",
      substringData: function(offset, count) {
        return this.data.substring(offset, offset + count);
      },
      appendData: function(text) {
        text = this.data + text;
        this.nodeValue = this.data = text;
        this.length = text.length;
      },
      insertData: function(offset, text) {
        this.replaceData(offset, 0, text);
      },
      deleteData: function(offset, count) {
        this.replaceData(offset, count, "");
      },
      replaceData: function(offset, count, text) {
        var start = this.data.substring(0, offset);
        var end = this.data.substring(offset + count);
        text = start + text + end;
        this.nodeValue = this.data = text;
        this.length = text.length;
      }
    };
    _extends(CharacterData, Node);
    function Text(symbol) {
      checkSymbol(symbol);
    }
    Text.prototype = {
      nodeName: "#text",
      nodeType: TEXT_NODE,
      splitText: function(offset) {
        var text = this.data;
        var newText = text.substring(offset);
        text = text.substring(0, offset);
        this.data = this.nodeValue = text;
        this.length = text.length;
        var newNode = this.ownerDocument.createTextNode(newText);
        if (this.parentNode) {
          this.parentNode.insertBefore(newNode, this.nextSibling);
        }
        return newNode;
      }
    };
    _extends(Text, CharacterData);
    function Comment(symbol) {
      checkSymbol(symbol);
    }
    Comment.prototype = {
      nodeName: "#comment",
      nodeType: COMMENT_NODE
    };
    _extends(Comment, CharacterData);
    function CDATASection(symbol) {
      checkSymbol(symbol);
    }
    CDATASection.prototype = {
      nodeName: "#cdata-section",
      nodeType: CDATA_SECTION_NODE
    };
    _extends(CDATASection, Text);
    function DocumentType(symbol) {
      checkSymbol(symbol);
    }
    DocumentType.prototype.nodeType = DOCUMENT_TYPE_NODE;
    _extends(DocumentType, Node);
    function Notation(symbol) {
      checkSymbol(symbol);
    }
    Notation.prototype.nodeType = NOTATION_NODE;
    _extends(Notation, Node);
    function Entity(symbol) {
      checkSymbol(symbol);
    }
    Entity.prototype.nodeType = ENTITY_NODE;
    _extends(Entity, Node);
    function EntityReference(symbol) {
      checkSymbol(symbol);
    }
    EntityReference.prototype.nodeType = ENTITY_REFERENCE_NODE;
    _extends(EntityReference, Node);
    function DocumentFragment(symbol) {
      checkSymbol(symbol);
    }
    DocumentFragment.prototype.nodeName = "#document-fragment";
    DocumentFragment.prototype.nodeType = DOCUMENT_FRAGMENT_NODE;
    _extends(DocumentFragment, Node);
    function ProcessingInstruction(symbol) {
      checkSymbol(symbol);
    }
    ProcessingInstruction.prototype.nodeType = PROCESSING_INSTRUCTION_NODE;
    _extends(ProcessingInstruction, CharacterData);
    function XMLSerializer() {
    }
    XMLSerializer.prototype.serializeToString = function(node, options) {
      return nodeSerializeToString.call(node, options);
    };
    Node.prototype.toString = nodeSerializeToString;
    function nodeSerializeToString(options) {
      var opts;
      if (typeof options === "function") {
        opts = { requireWellFormed: false, splitCDATASections: true, nodeFilter: options };
      } else if (options != null) {
        opts = {
          requireWellFormed: !!options.requireWellFormed,
          splitCDATASections: options.splitCDATASections !== false,
          nodeFilter: options.nodeFilter || null
        };
      } else {
        opts = { requireWellFormed: false, splitCDATASections: true, nodeFilter: null };
      }
      var buf = [];
      var refNode = this.nodeType === DOCUMENT_NODE && this.documentElement || this;
      var prefix = refNode.prefix;
      var uri = refNode.namespaceURI;
      if (uri && prefix == null) {
        var prefix = refNode.lookupPrefix(uri);
        if (prefix == null) {
          var visibleNamespaces = [
            { namespace: uri, prefix: null }
            //{namespace:uri,prefix:''}
          ];
        }
      }
      serializeToString(this, buf, visibleNamespaces, opts);
      return buf.join("");
    }
    function needNamespaceDefine(node, isHTML, visibleNamespaces) {
      var prefix = node.prefix || "";
      var uri = node.namespaceURI;
      if (!uri) {
        return false;
      }
      if (prefix === "xml" && uri === NAMESPACE.XML || uri === NAMESPACE.XMLNS) {
        return false;
      }
      var i2 = visibleNamespaces.length;
      while (i2--) {
        var ns = visibleNamespaces[i2];
        if (ns.prefix === prefix) {
          return ns.namespace !== uri;
        }
      }
      return true;
    }
    function addSerializedAttribute(buf, qualifiedName, value, requireWellFormed) {
      if (requireWellFormed && !g.QName_exact.test(qualifiedName)) {
        throw new DOMException(
          'The attribute name "' + qualifiedName + '" is not a valid XML QName',
          DOMExceptionName.InvalidStateError
        );
      }
      buf.push(" ", qualifiedName, '="', value.replace(/[<>&"\t\n\r]/g, _xmlEncoder), '"');
    }
    function serializeToString(node, buf, visibleNamespaces, opts) {
      if (!visibleNamespaces) {
        visibleNamespaces = [];
      }
      var nodeFilter = opts.nodeFilter;
      var requireWellFormed = opts.requireWellFormed;
      var splitCDATASections = opts.splitCDATASections;
      var doc = node.nodeType === DOCUMENT_NODE ? node : node.ownerDocument;
      var isHTML = doc.type === "html";
      walkDOM(
        node,
        { ns: visibleNamespaces },
        {
          enter: function(n, ctx) {
            var namespaces = ctx.ns;
            if (nodeFilter) {
              n = nodeFilter(n);
              if (n) {
                if (typeof n == "string") {
                  buf.push(n);
                  return null;
                }
              } else {
                return null;
              }
            }
            switch (n.nodeType) {
              case ELEMENT_NODE:
                var attrs = n.attributes;
                var len = attrs.length;
                var nodeName = n.tagName;
                var prefixedNodeName = nodeName;
                if (!isHTML && !n.prefix && n.namespaceURI) {
                  var defaultNS;
                  for (var ai = 0; ai < attrs.length; ai++) {
                    if (attrs.item(ai).name === "xmlns") {
                      defaultNS = attrs.item(ai).value;
                      break;
                    }
                  }
                  if (!defaultNS) {
                    for (var nsi = namespaces.length - 1; nsi >= 0; nsi--) {
                      var nsEntry = namespaces[nsi];
                      if (nsEntry.prefix === "" && nsEntry.namespace === n.namespaceURI) {
                        defaultNS = nsEntry.namespace;
                        break;
                      }
                    }
                  }
                  if (defaultNS !== n.namespaceURI) {
                    for (var nsi = namespaces.length - 1; nsi >= 0; nsi--) {
                      var nsEntry = namespaces[nsi];
                      if (nsEntry.namespace === n.namespaceURI) {
                        if (nsEntry.prefix) {
                          prefixedNodeName = nsEntry.prefix + ":" + nodeName;
                        }
                        break;
                      }
                    }
                  }
                }
                if (requireWellFormed && !g.QName_exact.test(prefixedNodeName)) {
                  throw new DOMException(
                    'The element name "' + prefixedNodeName + '" is not a valid XML QName',
                    DOMExceptionName.InvalidStateError
                  );
                }
                buf.push("<", prefixedNodeName);
                var childNamespaces = namespaces.slice();
                for (var i2 = 0; i2 < len; i2++) {
                  var attr = attrs.item(i2);
                  if (attr.prefix == "xmlns") {
                    childNamespaces.push({
                      prefix: attr.localName,
                      namespace: attr.value
                    });
                  } else if (attr.nodeName == "xmlns") {
                    childNamespaces.push({ prefix: "", namespace: attr.value });
                  }
                }
                for (var i2 = 0; i2 < len; i2++) {
                  var attr = attrs.item(i2);
                  if (needNamespaceDefine(attr, isHTML, childNamespaces)) {
                    var attrPrefix = attr.prefix || "";
                    var uri = attr.namespaceURI;
                    addSerializedAttribute(buf, attrPrefix ? "xmlns:" + attrPrefix : "xmlns", uri, requireWellFormed);
                    childNamespaces.push({ prefix: attrPrefix, namespace: uri });
                  }
                  var filteredAttr = nodeFilter ? nodeFilter(attr) : attr;
                  if (filteredAttr) {
                    if (typeof filteredAttr === "string") {
                      buf.push(filteredAttr);
                    } else {
                      addSerializedAttribute(buf, filteredAttr.name, filteredAttr.value, requireWellFormed);
                    }
                  }
                }
                if (nodeName === prefixedNodeName && needNamespaceDefine(n, isHTML, childNamespaces)) {
                  var nodePrefix = n.prefix || "";
                  var uri = n.namespaceURI;
                  addSerializedAttribute(buf, nodePrefix ? "xmlns:" + nodePrefix : "xmlns", uri, requireWellFormed);
                  childNamespaces.push({ prefix: nodePrefix, namespace: uri });
                }
                var canCloseTag = !n.firstChild;
                if (canCloseTag && (isHTML || n.namespaceURI === NAMESPACE.HTML)) {
                  canCloseTag = isHTMLVoidElement(nodeName);
                }
                if (canCloseTag) {
                  buf.push("/>");
                  return null;
                }
                buf.push(">");
                if (isHTML && isHTMLRawTextElement(nodeName)) {
                  var child = n.firstChild;
                  while (child) {
                    if (child.data) {
                      buf.push(child.data);
                    } else {
                      serializeToString(child, buf, childNamespaces.slice(), opts);
                    }
                    child = child.nextSibling;
                  }
                  buf.push("</", prefixedNodeName, ">");
                  return null;
                }
                return { ns: childNamespaces, tag: prefixedNodeName };
              case DOCUMENT_NODE:
              case DOCUMENT_FRAGMENT_NODE:
                if (requireWellFormed && n.nodeType === DOCUMENT_NODE && n.documentElement == null) {
                  throw new DOMException("The Document has no documentElement", DOMExceptionName.InvalidStateError);
                }
                return { ns: namespaces };
              case ATTRIBUTE_NODE:
                addSerializedAttribute(buf, n.name, n.value, requireWellFormed);
                return null;
              case TEXT_NODE:
                if (requireWellFormed && g.InvalidChar.test(n.data)) {
                  throw new DOMException(
                    "The Text node data contains characters outside the XML Char production",
                    DOMExceptionName.InvalidStateError
                  );
                }
                buf.push(n.data.replace(/[<&>]/g, _xmlEncoder));
                return null;
              case CDATA_SECTION_NODE:
                if (requireWellFormed && n.data.indexOf("]]>") !== -1) {
                  throw new DOMException('The CDATASection data contains "]]>"', DOMExceptionName.InvalidStateError);
                }
                if (splitCDATASections) {
                  buf.push(g.CDATA_START, n.data.replace(/]]>/g, "]]]]><![CDATA[>"), g.CDATA_END);
                } else {
                  buf.push(g.CDATA_START, n.data, g.CDATA_END);
                }
                return null;
              case COMMENT_NODE:
                if (requireWellFormed) {
                  if (g.InvalidChar.test(n.data)) {
                    throw new DOMException(
                      "The comment node data contains characters outside the XML Char production",
                      DOMExceptionName.InvalidStateError
                    );
                  }
                  if (n.data.indexOf("--") !== -1 || n.data[n.data.length - 1] === "-") {
                    throw new DOMException(
                      'The comment node data contains "--" or ends with "-"',
                      DOMExceptionName.InvalidStateError
                    );
                  }
                }
                buf.push(g.COMMENT_START, n.data, g.COMMENT_END);
                return null;
              case DOCUMENT_TYPE_NODE:
                var pubid = n.publicId;
                var sysid = n.systemId;
                if (requireWellFormed) {
                  if (!g.Name_exact.test(n.name)) {
                    throw new DOMException(
                      'The doctype name "' + n.name + '" is not a valid XML Name',
                      DOMExceptionName.InvalidStateError
                    );
                  }
                  if (pubid && !g.PubidLiteral_match.test(pubid)) {
                    throw new DOMException("DocumentType publicId is not a valid PubidLiteral", DOMExceptionName.InvalidStateError);
                  }
                  if (sysid && sysid !== "." && !g.SystemLiteral_match.test(sysid)) {
                    throw new DOMException("DocumentType systemId is not a valid SystemLiteral", DOMExceptionName.InvalidStateError);
                  }
                  if (n.internalSubset && n.internalSubset.indexOf("]>") !== -1) {
                    throw new DOMException('DocumentType internalSubset contains "]>"', DOMExceptionName.InvalidStateError);
                  }
                }
                buf.push(g.DOCTYPE_DECL_START, " ", n.name);
                if (pubid) {
                  buf.push(" ", g.PUBLIC, " ", pubid);
                  if (sysid && sysid !== ".") {
                    buf.push(" ", sysid);
                  }
                } else if (sysid && sysid !== ".") {
                  buf.push(" ", g.SYSTEM, " ", sysid);
                }
                if (n.internalSubset) {
                  buf.push(" [", n.internalSubset, "]");
                }
                buf.push(">");
                return null;
              case PROCESSING_INSTRUCTION_NODE:
                if (requireWellFormed) {
                  if (!g.NCName_exact.test(n.target) || n.target.toLowerCase() === "xml") {
                    throw new DOMException(
                      'The processing instruction target "' + n.target + '" is not a valid XML NCName or is reserved',
                      DOMExceptionName.InvalidStateError
                    );
                  }
                  if (g.InvalidChar.test(n.data)) {
                    throw new DOMException(
                      "The ProcessingInstruction data contains characters outside the XML Char production",
                      DOMExceptionName.InvalidStateError
                    );
                  }
                  if (n.data.indexOf("?>") !== -1) {
                    throw new DOMException('The ProcessingInstruction data contains "?>"', DOMExceptionName.InvalidStateError);
                  }
                }
                buf.push("<?", n.target, " ", n.data, "?>");
                return null;
              case ENTITY_REFERENCE_NODE:
                if (requireWellFormed && !g.Name_exact.test(n.nodeName)) {
                  throw new DOMException(
                    'The entity reference name "' + n.nodeName + '" is not a valid XML Name',
                    DOMExceptionName.InvalidStateError
                  );
                }
                buf.push("&", n.nodeName, ";");
                return null;
              //case ENTITY_NODE:
              //case NOTATION_NODE:
              default:
                buf.push("??", n.nodeName);
                return null;
            }
          },
          exit: function(n, childCtx) {
            if (childCtx && childCtx.tag) {
              buf.push("</", childCtx.tag, ">");
            }
          }
        }
      );
    }
    function importNode(doc, node, deep) {
      var destRoot;
      walkDOM(node, null, {
        enter: function(srcNode, destParent) {
          var destNode = srcNode.cloneNode(false);
          destNode.ownerDocument = doc;
          destNode.parentNode = null;
          if (destParent === null) {
            destRoot = destNode;
          } else {
            destParent.appendChild(destNode);
          }
          var shouldDeep = srcNode.nodeType === ATTRIBUTE_NODE || deep;
          return shouldDeep ? destNode : null;
        }
      });
      return destRoot;
    }
    function cloneNode(doc, node, deep) {
      var destRoot;
      walkDOM(node, null, {
        enter: function(srcNode, destParent) {
          var destNode = new srcNode.constructor(PDC);
          for (var n in srcNode) {
            if (hasOwn(srcNode, n)) {
              var v = srcNode[n];
              if (typeof v != "object") {
                if (v != destNode[n]) {
                  destNode[n] = v;
                }
              }
            }
          }
          if (srcNode.childNodes) {
            destNode.childNodes = new NodeList();
          }
          destNode.ownerDocument = doc;
          var shouldDeep = deep;
          switch (destNode.nodeType) {
            case ELEMENT_NODE:
              var attrs = srcNode.attributes;
              var attrs2 = destNode.attributes = new NamedNodeMap();
              var len = attrs.length;
              attrs2._ownerElement = destNode;
              for (var i2 = 0; i2 < len; i2++) {
                destNode.setAttributeNode(cloneNode(doc, attrs.item(i2), true));
              }
              break;
            case ATTRIBUTE_NODE:
              shouldDeep = true;
          }
          if (destParent !== null) {
            destParent.appendChild(destNode);
          } else {
            destRoot = destNode;
          }
          return shouldDeep ? destNode : null;
        }
      });
      return destRoot;
    }
    function __set__(object, key, value) {
      object[key] = value;
    }
    function childrenRefresh(node) {
      var ls = [];
      var child = node.firstChild;
      while (child) {
        if (child.nodeType === ELEMENT_NODE) {
          ls.push(child);
        }
        child = child.nextSibling;
      }
      return ls;
    }
    try {
      if (Object.defineProperty) {
        Object.defineProperty(LiveNodeList.prototype, "length", {
          get: function() {
            _updateLiveList(this);
            return this.$$length;
          }
        });
        Object.defineProperty(Node.prototype, "textContent", {
          get: function() {
            if (this.nodeType === ELEMENT_NODE || this.nodeType === DOCUMENT_FRAGMENT_NODE) {
              var buf = [];
              walkDOM(this, null, {
                enter: function(n) {
                  if (n.nodeType === ELEMENT_NODE || n.nodeType === DOCUMENT_FRAGMENT_NODE) {
                    return true;
                  }
                  if (n.nodeType === PROCESSING_INSTRUCTION_NODE || n.nodeType === COMMENT_NODE) {
                    return null;
                  }
                  buf.push(n.nodeValue);
                }
              });
              return buf.join("");
            }
            return this.nodeValue;
          },
          set: function(data) {
            switch (this.nodeType) {
              case ELEMENT_NODE:
              case DOCUMENT_FRAGMENT_NODE:
                while (this.firstChild) {
                  this.removeChild(this.firstChild);
                }
                if (data || String(data)) {
                  this.appendChild(this.ownerDocument.createTextNode(data));
                }
                break;
              default:
                this.data = data;
                this.value = data;
                this.nodeValue = data;
            }
          }
        });
        Object.defineProperty(CharacterData.prototype, "data", {
          get: function() {
            return this._data != null ? this._data : "";
          },
          set: function(v) {
            this._data = v;
            this.length = typeof v === "string" ? v.length : 0;
          }
        });
        Object.defineProperty(CharacterData.prototype, "nodeValue", {
          get: function() {
            return this.data;
          },
          set: function(v) {
            this.data = v;
          },
          enumerable: true,
          configurable: true
        });
        Object.defineProperty(Element.prototype, "children", {
          get: function() {
            return new LiveNodeList(this, childrenRefresh);
          }
        });
        Object.defineProperty(Document.prototype, "children", {
          get: function() {
            return new LiveNodeList(this, childrenRefresh);
          }
        });
        Object.defineProperty(DocumentFragment.prototype, "children", {
          get: function() {
            return new LiveNodeList(this, childrenRefresh);
          }
        });
        __set__ = function(object, key, value) {
          object["$$" + key] = value;
        };
      }
    } catch (e) {
    }
    exports._updateLiveList = _updateLiveList;
    exports.Attr = Attr2;
    exports.CDATASection = CDATASection;
    exports.CharacterData = CharacterData;
    exports.Comment = Comment;
    exports.Document = Document;
    exports.DocumentFragment = DocumentFragment;
    exports.DocumentType = DocumentType;
    exports.DOMImplementation = DOMImplementation;
    exports.Element = Element;
    exports.Entity = Entity;
    exports.EntityReference = EntityReference;
    exports.LiveNodeList = LiveNodeList;
    exports.NamedNodeMap = NamedNodeMap;
    exports.Node = Node;
    exports.NodeList = NodeList;
    exports.Notation = Notation;
    exports.Text = Text;
    exports.ProcessingInstruction = ProcessingInstruction;
    exports.walkDOM = walkDOM;
    exports.XMLSerializer = XMLSerializer;
  }
});

// node_modules/@xmldom/xmldom/lib/entities.js
var require_entities = __commonJS({
  "node_modules/@xmldom/xmldom/lib/entities.js"(exports) {
    "use strict";
    var freeze = require_conventions().freeze;
    exports.XML_ENTITIES = freeze({
      amp: "&",
      apos: "'",
      gt: ">",
      lt: "<",
      quot: '"'
    });
    exports.HTML_ENTITIES = freeze({
      Aacute: "\xC1",
      aacute: "\xE1",
      Abreve: "\u0102",
      abreve: "\u0103",
      ac: "\u223E",
      acd: "\u223F",
      acE: "\u223E\u0333",
      Acirc: "\xC2",
      acirc: "\xE2",
      acute: "\xB4",
      Acy: "\u0410",
      acy: "\u0430",
      AElig: "\xC6",
      aelig: "\xE6",
      af: "\u2061",
      Afr: "\u{1D504}",
      afr: "\u{1D51E}",
      Agrave: "\xC0",
      agrave: "\xE0",
      alefsym: "\u2135",
      aleph: "\u2135",
      Alpha: "\u0391",
      alpha: "\u03B1",
      Amacr: "\u0100",
      amacr: "\u0101",
      amalg: "\u2A3F",
      AMP: "&",
      amp: "&",
      And: "\u2A53",
      and: "\u2227",
      andand: "\u2A55",
      andd: "\u2A5C",
      andslope: "\u2A58",
      andv: "\u2A5A",
      ang: "\u2220",
      ange: "\u29A4",
      angle: "\u2220",
      angmsd: "\u2221",
      angmsdaa: "\u29A8",
      angmsdab: "\u29A9",
      angmsdac: "\u29AA",
      angmsdad: "\u29AB",
      angmsdae: "\u29AC",
      angmsdaf: "\u29AD",
      angmsdag: "\u29AE",
      angmsdah: "\u29AF",
      angrt: "\u221F",
      angrtvb: "\u22BE",
      angrtvbd: "\u299D",
      angsph: "\u2222",
      angst: "\xC5",
      angzarr: "\u237C",
      Aogon: "\u0104",
      aogon: "\u0105",
      Aopf: "\u{1D538}",
      aopf: "\u{1D552}",
      ap: "\u2248",
      apacir: "\u2A6F",
      apE: "\u2A70",
      ape: "\u224A",
      apid: "\u224B",
      apos: "'",
      ApplyFunction: "\u2061",
      approx: "\u2248",
      approxeq: "\u224A",
      Aring: "\xC5",
      aring: "\xE5",
      Ascr: "\u{1D49C}",
      ascr: "\u{1D4B6}",
      Assign: "\u2254",
      ast: "*",
      asymp: "\u2248",
      asympeq: "\u224D",
      Atilde: "\xC3",
      atilde: "\xE3",
      Auml: "\xC4",
      auml: "\xE4",
      awconint: "\u2233",
      awint: "\u2A11",
      backcong: "\u224C",
      backepsilon: "\u03F6",
      backprime: "\u2035",
      backsim: "\u223D",
      backsimeq: "\u22CD",
      Backslash: "\u2216",
      Barv: "\u2AE7",
      barvee: "\u22BD",
      Barwed: "\u2306",
      barwed: "\u2305",
      barwedge: "\u2305",
      bbrk: "\u23B5",
      bbrktbrk: "\u23B6",
      bcong: "\u224C",
      Bcy: "\u0411",
      bcy: "\u0431",
      bdquo: "\u201E",
      becaus: "\u2235",
      Because: "\u2235",
      because: "\u2235",
      bemptyv: "\u29B0",
      bepsi: "\u03F6",
      bernou: "\u212C",
      Bernoullis: "\u212C",
      Beta: "\u0392",
      beta: "\u03B2",
      beth: "\u2136",
      between: "\u226C",
      Bfr: "\u{1D505}",
      bfr: "\u{1D51F}",
      bigcap: "\u22C2",
      bigcirc: "\u25EF",
      bigcup: "\u22C3",
      bigodot: "\u2A00",
      bigoplus: "\u2A01",
      bigotimes: "\u2A02",
      bigsqcup: "\u2A06",
      bigstar: "\u2605",
      bigtriangledown: "\u25BD",
      bigtriangleup: "\u25B3",
      biguplus: "\u2A04",
      bigvee: "\u22C1",
      bigwedge: "\u22C0",
      bkarow: "\u290D",
      blacklozenge: "\u29EB",
      blacksquare: "\u25AA",
      blacktriangle: "\u25B4",
      blacktriangledown: "\u25BE",
      blacktriangleleft: "\u25C2",
      blacktriangleright: "\u25B8",
      blank: "\u2423",
      blk12: "\u2592",
      blk14: "\u2591",
      blk34: "\u2593",
      block: "\u2588",
      bne: "=\u20E5",
      bnequiv: "\u2261\u20E5",
      bNot: "\u2AED",
      bnot: "\u2310",
      Bopf: "\u{1D539}",
      bopf: "\u{1D553}",
      bot: "\u22A5",
      bottom: "\u22A5",
      bowtie: "\u22C8",
      boxbox: "\u29C9",
      boxDL: "\u2557",
      boxDl: "\u2556",
      boxdL: "\u2555",
      boxdl: "\u2510",
      boxDR: "\u2554",
      boxDr: "\u2553",
      boxdR: "\u2552",
      boxdr: "\u250C",
      boxH: "\u2550",
      boxh: "\u2500",
      boxHD: "\u2566",
      boxHd: "\u2564",
      boxhD: "\u2565",
      boxhd: "\u252C",
      boxHU: "\u2569",
      boxHu: "\u2567",
      boxhU: "\u2568",
      boxhu: "\u2534",
      boxminus: "\u229F",
      boxplus: "\u229E",
      boxtimes: "\u22A0",
      boxUL: "\u255D",
      boxUl: "\u255C",
      boxuL: "\u255B",
      boxul: "\u2518",
      boxUR: "\u255A",
      boxUr: "\u2559",
      boxuR: "\u2558",
      boxur: "\u2514",
      boxV: "\u2551",
      boxv: "\u2502",
      boxVH: "\u256C",
      boxVh: "\u256B",
      boxvH: "\u256A",
      boxvh: "\u253C",
      boxVL: "\u2563",
      boxVl: "\u2562",
      boxvL: "\u2561",
      boxvl: "\u2524",
      boxVR: "\u2560",
      boxVr: "\u255F",
      boxvR: "\u255E",
      boxvr: "\u251C",
      bprime: "\u2035",
      Breve: "\u02D8",
      breve: "\u02D8",
      brvbar: "\xA6",
      Bscr: "\u212C",
      bscr: "\u{1D4B7}",
      bsemi: "\u204F",
      bsim: "\u223D",
      bsime: "\u22CD",
      bsol: "\\",
      bsolb: "\u29C5",
      bsolhsub: "\u27C8",
      bull: "\u2022",
      bullet: "\u2022",
      bump: "\u224E",
      bumpE: "\u2AAE",
      bumpe: "\u224F",
      Bumpeq: "\u224E",
      bumpeq: "\u224F",
      Cacute: "\u0106",
      cacute: "\u0107",
      Cap: "\u22D2",
      cap: "\u2229",
      capand: "\u2A44",
      capbrcup: "\u2A49",
      capcap: "\u2A4B",
      capcup: "\u2A47",
      capdot: "\u2A40",
      CapitalDifferentialD: "\u2145",
      caps: "\u2229\uFE00",
      caret: "\u2041",
      caron: "\u02C7",
      Cayleys: "\u212D",
      ccaps: "\u2A4D",
      Ccaron: "\u010C",
      ccaron: "\u010D",
      Ccedil: "\xC7",
      ccedil: "\xE7",
      Ccirc: "\u0108",
      ccirc: "\u0109",
      Cconint: "\u2230",
      ccups: "\u2A4C",
      ccupssm: "\u2A50",
      Cdot: "\u010A",
      cdot: "\u010B",
      cedil: "\xB8",
      Cedilla: "\xB8",
      cemptyv: "\u29B2",
      cent: "\xA2",
      CenterDot: "\xB7",
      centerdot: "\xB7",
      Cfr: "\u212D",
      cfr: "\u{1D520}",
      CHcy: "\u0427",
      chcy: "\u0447",
      check: "\u2713",
      checkmark: "\u2713",
      Chi: "\u03A7",
      chi: "\u03C7",
      cir: "\u25CB",
      circ: "\u02C6",
      circeq: "\u2257",
      circlearrowleft: "\u21BA",
      circlearrowright: "\u21BB",
      circledast: "\u229B",
      circledcirc: "\u229A",
      circleddash: "\u229D",
      CircleDot: "\u2299",
      circledR: "\xAE",
      circledS: "\u24C8",
      CircleMinus: "\u2296",
      CirclePlus: "\u2295",
      CircleTimes: "\u2297",
      cirE: "\u29C3",
      cire: "\u2257",
      cirfnint: "\u2A10",
      cirmid: "\u2AEF",
      cirscir: "\u29C2",
      ClockwiseContourIntegral: "\u2232",
      CloseCurlyDoubleQuote: "\u201D",
      CloseCurlyQuote: "\u2019",
      clubs: "\u2663",
      clubsuit: "\u2663",
      Colon: "\u2237",
      colon: ":",
      Colone: "\u2A74",
      colone: "\u2254",
      coloneq: "\u2254",
      comma: ",",
      commat: "@",
      comp: "\u2201",
      compfn: "\u2218",
      complement: "\u2201",
      complexes: "\u2102",
      cong: "\u2245",
      congdot: "\u2A6D",
      Congruent: "\u2261",
      Conint: "\u222F",
      conint: "\u222E",
      ContourIntegral: "\u222E",
      Copf: "\u2102",
      copf: "\u{1D554}",
      coprod: "\u2210",
      Coproduct: "\u2210",
      COPY: "\xA9",
      copy: "\xA9",
      copysr: "\u2117",
      CounterClockwiseContourIntegral: "\u2233",
      crarr: "\u21B5",
      Cross: "\u2A2F",
      cross: "\u2717",
      Cscr: "\u{1D49E}",
      cscr: "\u{1D4B8}",
      csub: "\u2ACF",
      csube: "\u2AD1",
      csup: "\u2AD0",
      csupe: "\u2AD2",
      ctdot: "\u22EF",
      cudarrl: "\u2938",
      cudarrr: "\u2935",
      cuepr: "\u22DE",
      cuesc: "\u22DF",
      cularr: "\u21B6",
      cularrp: "\u293D",
      Cup: "\u22D3",
      cup: "\u222A",
      cupbrcap: "\u2A48",
      CupCap: "\u224D",
      cupcap: "\u2A46",
      cupcup: "\u2A4A",
      cupdot: "\u228D",
      cupor: "\u2A45",
      cups: "\u222A\uFE00",
      curarr: "\u21B7",
      curarrm: "\u293C",
      curlyeqprec: "\u22DE",
      curlyeqsucc: "\u22DF",
      curlyvee: "\u22CE",
      curlywedge: "\u22CF",
      curren: "\xA4",
      curvearrowleft: "\u21B6",
      curvearrowright: "\u21B7",
      cuvee: "\u22CE",
      cuwed: "\u22CF",
      cwconint: "\u2232",
      cwint: "\u2231",
      cylcty: "\u232D",
      Dagger: "\u2021",
      dagger: "\u2020",
      daleth: "\u2138",
      Darr: "\u21A1",
      dArr: "\u21D3",
      darr: "\u2193",
      dash: "\u2010",
      Dashv: "\u2AE4",
      dashv: "\u22A3",
      dbkarow: "\u290F",
      dblac: "\u02DD",
      Dcaron: "\u010E",
      dcaron: "\u010F",
      Dcy: "\u0414",
      dcy: "\u0434",
      DD: "\u2145",
      dd: "\u2146",
      ddagger: "\u2021",
      ddarr: "\u21CA",
      DDotrahd: "\u2911",
      ddotseq: "\u2A77",
      deg: "\xB0",
      Del: "\u2207",
      Delta: "\u0394",
      delta: "\u03B4",
      demptyv: "\u29B1",
      dfisht: "\u297F",
      Dfr: "\u{1D507}",
      dfr: "\u{1D521}",
      dHar: "\u2965",
      dharl: "\u21C3",
      dharr: "\u21C2",
      DiacriticalAcute: "\xB4",
      DiacriticalDot: "\u02D9",
      DiacriticalDoubleAcute: "\u02DD",
      DiacriticalGrave: "`",
      DiacriticalTilde: "\u02DC",
      diam: "\u22C4",
      Diamond: "\u22C4",
      diamond: "\u22C4",
      diamondsuit: "\u2666",
      diams: "\u2666",
      die: "\xA8",
      DifferentialD: "\u2146",
      digamma: "\u03DD",
      disin: "\u22F2",
      div: "\xF7",
      divide: "\xF7",
      divideontimes: "\u22C7",
      divonx: "\u22C7",
      DJcy: "\u0402",
      djcy: "\u0452",
      dlcorn: "\u231E",
      dlcrop: "\u230D",
      dollar: "$",
      Dopf: "\u{1D53B}",
      dopf: "\u{1D555}",
      Dot: "\xA8",
      dot: "\u02D9",
      DotDot: "\u20DC",
      doteq: "\u2250",
      doteqdot: "\u2251",
      DotEqual: "\u2250",
      dotminus: "\u2238",
      dotplus: "\u2214",
      dotsquare: "\u22A1",
      doublebarwedge: "\u2306",
      DoubleContourIntegral: "\u222F",
      DoubleDot: "\xA8",
      DoubleDownArrow: "\u21D3",
      DoubleLeftArrow: "\u21D0",
      DoubleLeftRightArrow: "\u21D4",
      DoubleLeftTee: "\u2AE4",
      DoubleLongLeftArrow: "\u27F8",
      DoubleLongLeftRightArrow: "\u27FA",
      DoubleLongRightArrow: "\u27F9",
      DoubleRightArrow: "\u21D2",
      DoubleRightTee: "\u22A8",
      DoubleUpArrow: "\u21D1",
      DoubleUpDownArrow: "\u21D5",
      DoubleVerticalBar: "\u2225",
      DownArrow: "\u2193",
      Downarrow: "\u21D3",
      downarrow: "\u2193",
      DownArrowBar: "\u2913",
      DownArrowUpArrow: "\u21F5",
      DownBreve: "\u0311",
      downdownarrows: "\u21CA",
      downharpoonleft: "\u21C3",
      downharpoonright: "\u21C2",
      DownLeftRightVector: "\u2950",
      DownLeftTeeVector: "\u295E",
      DownLeftVector: "\u21BD",
      DownLeftVectorBar: "\u2956",
      DownRightTeeVector: "\u295F",
      DownRightVector: "\u21C1",
      DownRightVectorBar: "\u2957",
      DownTee: "\u22A4",
      DownTeeArrow: "\u21A7",
      drbkarow: "\u2910",
      drcorn: "\u231F",
      drcrop: "\u230C",
      Dscr: "\u{1D49F}",
      dscr: "\u{1D4B9}",
      DScy: "\u0405",
      dscy: "\u0455",
      dsol: "\u29F6",
      Dstrok: "\u0110",
      dstrok: "\u0111",
      dtdot: "\u22F1",
      dtri: "\u25BF",
      dtrif: "\u25BE",
      duarr: "\u21F5",
      duhar: "\u296F",
      dwangle: "\u29A6",
      DZcy: "\u040F",
      dzcy: "\u045F",
      dzigrarr: "\u27FF",
      Eacute: "\xC9",
      eacute: "\xE9",
      easter: "\u2A6E",
      Ecaron: "\u011A",
      ecaron: "\u011B",
      ecir: "\u2256",
      Ecirc: "\xCA",
      ecirc: "\xEA",
      ecolon: "\u2255",
      Ecy: "\u042D",
      ecy: "\u044D",
      eDDot: "\u2A77",
      Edot: "\u0116",
      eDot: "\u2251",
      edot: "\u0117",
      ee: "\u2147",
      efDot: "\u2252",
      Efr: "\u{1D508}",
      efr: "\u{1D522}",
      eg: "\u2A9A",
      Egrave: "\xC8",
      egrave: "\xE8",
      egs: "\u2A96",
      egsdot: "\u2A98",
      el: "\u2A99",
      Element: "\u2208",
      elinters: "\u23E7",
      ell: "\u2113",
      els: "\u2A95",
      elsdot: "\u2A97",
      Emacr: "\u0112",
      emacr: "\u0113",
      empty: "\u2205",
      emptyset: "\u2205",
      EmptySmallSquare: "\u25FB",
      emptyv: "\u2205",
      EmptyVerySmallSquare: "\u25AB",
      emsp: "\u2003",
      emsp13: "\u2004",
      emsp14: "\u2005",
      ENG: "\u014A",
      eng: "\u014B",
      ensp: "\u2002",
      Eogon: "\u0118",
      eogon: "\u0119",
      Eopf: "\u{1D53C}",
      eopf: "\u{1D556}",
      epar: "\u22D5",
      eparsl: "\u29E3",
      eplus: "\u2A71",
      epsi: "\u03B5",
      Epsilon: "\u0395",
      epsilon: "\u03B5",
      epsiv: "\u03F5",
      eqcirc: "\u2256",
      eqcolon: "\u2255",
      eqsim: "\u2242",
      eqslantgtr: "\u2A96",
      eqslantless: "\u2A95",
      Equal: "\u2A75",
      equals: "=",
      EqualTilde: "\u2242",
      equest: "\u225F",
      Equilibrium: "\u21CC",
      equiv: "\u2261",
      equivDD: "\u2A78",
      eqvparsl: "\u29E5",
      erarr: "\u2971",
      erDot: "\u2253",
      Escr: "\u2130",
      escr: "\u212F",
      esdot: "\u2250",
      Esim: "\u2A73",
      esim: "\u2242",
      Eta: "\u0397",
      eta: "\u03B7",
      ETH: "\xD0",
      eth: "\xF0",
      Euml: "\xCB",
      euml: "\xEB",
      euro: "\u20AC",
      excl: "!",
      exist: "\u2203",
      Exists: "\u2203",
      expectation: "\u2130",
      ExponentialE: "\u2147",
      exponentiale: "\u2147",
      fallingdotseq: "\u2252",
      Fcy: "\u0424",
      fcy: "\u0444",
      female: "\u2640",
      ffilig: "\uFB03",
      fflig: "\uFB00",
      ffllig: "\uFB04",
      Ffr: "\u{1D509}",
      ffr: "\u{1D523}",
      filig: "\uFB01",
      FilledSmallSquare: "\u25FC",
      FilledVerySmallSquare: "\u25AA",
      fjlig: "fj",
      flat: "\u266D",
      fllig: "\uFB02",
      fltns: "\u25B1",
      fnof: "\u0192",
      Fopf: "\u{1D53D}",
      fopf: "\u{1D557}",
      ForAll: "\u2200",
      forall: "\u2200",
      fork: "\u22D4",
      forkv: "\u2AD9",
      Fouriertrf: "\u2131",
      fpartint: "\u2A0D",
      frac12: "\xBD",
      frac13: "\u2153",
      frac14: "\xBC",
      frac15: "\u2155",
      frac16: "\u2159",
      frac18: "\u215B",
      frac23: "\u2154",
      frac25: "\u2156",
      frac34: "\xBE",
      frac35: "\u2157",
      frac38: "\u215C",
      frac45: "\u2158",
      frac56: "\u215A",
      frac58: "\u215D",
      frac78: "\u215E",
      frasl: "\u2044",
      frown: "\u2322",
      Fscr: "\u2131",
      fscr: "\u{1D4BB}",
      gacute: "\u01F5",
      Gamma: "\u0393",
      gamma: "\u03B3",
      Gammad: "\u03DC",
      gammad: "\u03DD",
      gap: "\u2A86",
      Gbreve: "\u011E",
      gbreve: "\u011F",
      Gcedil: "\u0122",
      Gcirc: "\u011C",
      gcirc: "\u011D",
      Gcy: "\u0413",
      gcy: "\u0433",
      Gdot: "\u0120",
      gdot: "\u0121",
      gE: "\u2267",
      ge: "\u2265",
      gEl: "\u2A8C",
      gel: "\u22DB",
      geq: "\u2265",
      geqq: "\u2267",
      geqslant: "\u2A7E",
      ges: "\u2A7E",
      gescc: "\u2AA9",
      gesdot: "\u2A80",
      gesdoto: "\u2A82",
      gesdotol: "\u2A84",
      gesl: "\u22DB\uFE00",
      gesles: "\u2A94",
      Gfr: "\u{1D50A}",
      gfr: "\u{1D524}",
      Gg: "\u22D9",
      gg: "\u226B",
      ggg: "\u22D9",
      gimel: "\u2137",
      GJcy: "\u0403",
      gjcy: "\u0453",
      gl: "\u2277",
      gla: "\u2AA5",
      glE: "\u2A92",
      glj: "\u2AA4",
      gnap: "\u2A8A",
      gnapprox: "\u2A8A",
      gnE: "\u2269",
      gne: "\u2A88",
      gneq: "\u2A88",
      gneqq: "\u2269",
      gnsim: "\u22E7",
      Gopf: "\u{1D53E}",
      gopf: "\u{1D558}",
      grave: "`",
      GreaterEqual: "\u2265",
      GreaterEqualLess: "\u22DB",
      GreaterFullEqual: "\u2267",
      GreaterGreater: "\u2AA2",
      GreaterLess: "\u2277",
      GreaterSlantEqual: "\u2A7E",
      GreaterTilde: "\u2273",
      Gscr: "\u{1D4A2}",
      gscr: "\u210A",
      gsim: "\u2273",
      gsime: "\u2A8E",
      gsiml: "\u2A90",
      Gt: "\u226B",
      GT: ">",
      gt: ">",
      gtcc: "\u2AA7",
      gtcir: "\u2A7A",
      gtdot: "\u22D7",
      gtlPar: "\u2995",
      gtquest: "\u2A7C",
      gtrapprox: "\u2A86",
      gtrarr: "\u2978",
      gtrdot: "\u22D7",
      gtreqless: "\u22DB",
      gtreqqless: "\u2A8C",
      gtrless: "\u2277",
      gtrsim: "\u2273",
      gvertneqq: "\u2269\uFE00",
      gvnE: "\u2269\uFE00",
      Hacek: "\u02C7",
      hairsp: "\u200A",
      half: "\xBD",
      hamilt: "\u210B",
      HARDcy: "\u042A",
      hardcy: "\u044A",
      hArr: "\u21D4",
      harr: "\u2194",
      harrcir: "\u2948",
      harrw: "\u21AD",
      Hat: "^",
      hbar: "\u210F",
      Hcirc: "\u0124",
      hcirc: "\u0125",
      hearts: "\u2665",
      heartsuit: "\u2665",
      hellip: "\u2026",
      hercon: "\u22B9",
      Hfr: "\u210C",
      hfr: "\u{1D525}",
      HilbertSpace: "\u210B",
      hksearow: "\u2925",
      hkswarow: "\u2926",
      hoarr: "\u21FF",
      homtht: "\u223B",
      hookleftarrow: "\u21A9",
      hookrightarrow: "\u21AA",
      Hopf: "\u210D",
      hopf: "\u{1D559}",
      horbar: "\u2015",
      HorizontalLine: "\u2500",
      Hscr: "\u210B",
      hscr: "\u{1D4BD}",
      hslash: "\u210F",
      Hstrok: "\u0126",
      hstrok: "\u0127",
      HumpDownHump: "\u224E",
      HumpEqual: "\u224F",
      hybull: "\u2043",
      hyphen: "\u2010",
      Iacute: "\xCD",
      iacute: "\xED",
      ic: "\u2063",
      Icirc: "\xCE",
      icirc: "\xEE",
      Icy: "\u0418",
      icy: "\u0438",
      Idot: "\u0130",
      IEcy: "\u0415",
      iecy: "\u0435",
      iexcl: "\xA1",
      iff: "\u21D4",
      Ifr: "\u2111",
      ifr: "\u{1D526}",
      Igrave: "\xCC",
      igrave: "\xEC",
      ii: "\u2148",
      iiiint: "\u2A0C",
      iiint: "\u222D",
      iinfin: "\u29DC",
      iiota: "\u2129",
      IJlig: "\u0132",
      ijlig: "\u0133",
      Im: "\u2111",
      Imacr: "\u012A",
      imacr: "\u012B",
      image: "\u2111",
      ImaginaryI: "\u2148",
      imagline: "\u2110",
      imagpart: "\u2111",
      imath: "\u0131",
      imof: "\u22B7",
      imped: "\u01B5",
      Implies: "\u21D2",
      in: "\u2208",
      incare: "\u2105",
      infin: "\u221E",
      infintie: "\u29DD",
      inodot: "\u0131",
      Int: "\u222C",
      int: "\u222B",
      intcal: "\u22BA",
      integers: "\u2124",
      Integral: "\u222B",
      intercal: "\u22BA",
      Intersection: "\u22C2",
      intlarhk: "\u2A17",
      intprod: "\u2A3C",
      InvisibleComma: "\u2063",
      InvisibleTimes: "\u2062",
      IOcy: "\u0401",
      iocy: "\u0451",
      Iogon: "\u012E",
      iogon: "\u012F",
      Iopf: "\u{1D540}",
      iopf: "\u{1D55A}",
      Iota: "\u0399",
      iota: "\u03B9",
      iprod: "\u2A3C",
      iquest: "\xBF",
      Iscr: "\u2110",
      iscr: "\u{1D4BE}",
      isin: "\u2208",
      isindot: "\u22F5",
      isinE: "\u22F9",
      isins: "\u22F4",
      isinsv: "\u22F3",
      isinv: "\u2208",
      it: "\u2062",
      Itilde: "\u0128",
      itilde: "\u0129",
      Iukcy: "\u0406",
      iukcy: "\u0456",
      Iuml: "\xCF",
      iuml: "\xEF",
      Jcirc: "\u0134",
      jcirc: "\u0135",
      Jcy: "\u0419",
      jcy: "\u0439",
      Jfr: "\u{1D50D}",
      jfr: "\u{1D527}",
      jmath: "\u0237",
      Jopf: "\u{1D541}",
      jopf: "\u{1D55B}",
      Jscr: "\u{1D4A5}",
      jscr: "\u{1D4BF}",
      Jsercy: "\u0408",
      jsercy: "\u0458",
      Jukcy: "\u0404",
      jukcy: "\u0454",
      Kappa: "\u039A",
      kappa: "\u03BA",
      kappav: "\u03F0",
      Kcedil: "\u0136",
      kcedil: "\u0137",
      Kcy: "\u041A",
      kcy: "\u043A",
      Kfr: "\u{1D50E}",
      kfr: "\u{1D528}",
      kgreen: "\u0138",
      KHcy: "\u0425",
      khcy: "\u0445",
      KJcy: "\u040C",
      kjcy: "\u045C",
      Kopf: "\u{1D542}",
      kopf: "\u{1D55C}",
      Kscr: "\u{1D4A6}",
      kscr: "\u{1D4C0}",
      lAarr: "\u21DA",
      Lacute: "\u0139",
      lacute: "\u013A",
      laemptyv: "\u29B4",
      lagran: "\u2112",
      Lambda: "\u039B",
      lambda: "\u03BB",
      Lang: "\u27EA",
      lang: "\u27E8",
      langd: "\u2991",
      langle: "\u27E8",
      lap: "\u2A85",
      Laplacetrf: "\u2112",
      laquo: "\xAB",
      Larr: "\u219E",
      lArr: "\u21D0",
      larr: "\u2190",
      larrb: "\u21E4",
      larrbfs: "\u291F",
      larrfs: "\u291D",
      larrhk: "\u21A9",
      larrlp: "\u21AB",
      larrpl: "\u2939",
      larrsim: "\u2973",
      larrtl: "\u21A2",
      lat: "\u2AAB",
      lAtail: "\u291B",
      latail: "\u2919",
      late: "\u2AAD",
      lates: "\u2AAD\uFE00",
      lBarr: "\u290E",
      lbarr: "\u290C",
      lbbrk: "\u2772",
      lbrace: "{",
      lbrack: "[",
      lbrke: "\u298B",
      lbrksld: "\u298F",
      lbrkslu: "\u298D",
      Lcaron: "\u013D",
      lcaron: "\u013E",
      Lcedil: "\u013B",
      lcedil: "\u013C",
      lceil: "\u2308",
      lcub: "{",
      Lcy: "\u041B",
      lcy: "\u043B",
      ldca: "\u2936",
      ldquo: "\u201C",
      ldquor: "\u201E",
      ldrdhar: "\u2967",
      ldrushar: "\u294B",
      ldsh: "\u21B2",
      lE: "\u2266",
      le: "\u2264",
      LeftAngleBracket: "\u27E8",
      LeftArrow: "\u2190",
      Leftarrow: "\u21D0",
      leftarrow: "\u2190",
      LeftArrowBar: "\u21E4",
      LeftArrowRightArrow: "\u21C6",
      leftarrowtail: "\u21A2",
      LeftCeiling: "\u2308",
      LeftDoubleBracket: "\u27E6",
      LeftDownTeeVector: "\u2961",
      LeftDownVector: "\u21C3",
      LeftDownVectorBar: "\u2959",
      LeftFloor: "\u230A",
      leftharpoondown: "\u21BD",
      leftharpoonup: "\u21BC",
      leftleftarrows: "\u21C7",
      LeftRightArrow: "\u2194",
      Leftrightarrow: "\u21D4",
      leftrightarrow: "\u2194",
      leftrightarrows: "\u21C6",
      leftrightharpoons: "\u21CB",
      leftrightsquigarrow: "\u21AD",
      LeftRightVector: "\u294E",
      LeftTee: "\u22A3",
      LeftTeeArrow: "\u21A4",
      LeftTeeVector: "\u295A",
      leftthreetimes: "\u22CB",
      LeftTriangle: "\u22B2",
      LeftTriangleBar: "\u29CF",
      LeftTriangleEqual: "\u22B4",
      LeftUpDownVector: "\u2951",
      LeftUpTeeVector: "\u2960",
      LeftUpVector: "\u21BF",
      LeftUpVectorBar: "\u2958",
      LeftVector: "\u21BC",
      LeftVectorBar: "\u2952",
      lEg: "\u2A8B",
      leg: "\u22DA",
      leq: "\u2264",
      leqq: "\u2266",
      leqslant: "\u2A7D",
      les: "\u2A7D",
      lescc: "\u2AA8",
      lesdot: "\u2A7F",
      lesdoto: "\u2A81",
      lesdotor: "\u2A83",
      lesg: "\u22DA\uFE00",
      lesges: "\u2A93",
      lessapprox: "\u2A85",
      lessdot: "\u22D6",
      lesseqgtr: "\u22DA",
      lesseqqgtr: "\u2A8B",
      LessEqualGreater: "\u22DA",
      LessFullEqual: "\u2266",
      LessGreater: "\u2276",
      lessgtr: "\u2276",
      LessLess: "\u2AA1",
      lesssim: "\u2272",
      LessSlantEqual: "\u2A7D",
      LessTilde: "\u2272",
      lfisht: "\u297C",
      lfloor: "\u230A",
      Lfr: "\u{1D50F}",
      lfr: "\u{1D529}",
      lg: "\u2276",
      lgE: "\u2A91",
      lHar: "\u2962",
      lhard: "\u21BD",
      lharu: "\u21BC",
      lharul: "\u296A",
      lhblk: "\u2584",
      LJcy: "\u0409",
      ljcy: "\u0459",
      Ll: "\u22D8",
      ll: "\u226A",
      llarr: "\u21C7",
      llcorner: "\u231E",
      Lleftarrow: "\u21DA",
      llhard: "\u296B",
      lltri: "\u25FA",
      Lmidot: "\u013F",
      lmidot: "\u0140",
      lmoust: "\u23B0",
      lmoustache: "\u23B0",
      lnap: "\u2A89",
      lnapprox: "\u2A89",
      lnE: "\u2268",
      lne: "\u2A87",
      lneq: "\u2A87",
      lneqq: "\u2268",
      lnsim: "\u22E6",
      loang: "\u27EC",
      loarr: "\u21FD",
      lobrk: "\u27E6",
      LongLeftArrow: "\u27F5",
      Longleftarrow: "\u27F8",
      longleftarrow: "\u27F5",
      LongLeftRightArrow: "\u27F7",
      Longleftrightarrow: "\u27FA",
      longleftrightarrow: "\u27F7",
      longmapsto: "\u27FC",
      LongRightArrow: "\u27F6",
      Longrightarrow: "\u27F9",
      longrightarrow: "\u27F6",
      looparrowleft: "\u21AB",
      looparrowright: "\u21AC",
      lopar: "\u2985",
      Lopf: "\u{1D543}",
      lopf: "\u{1D55D}",
      loplus: "\u2A2D",
      lotimes: "\u2A34",
      lowast: "\u2217",
      lowbar: "_",
      LowerLeftArrow: "\u2199",
      LowerRightArrow: "\u2198",
      loz: "\u25CA",
      lozenge: "\u25CA",
      lozf: "\u29EB",
      lpar: "(",
      lparlt: "\u2993",
      lrarr: "\u21C6",
      lrcorner: "\u231F",
      lrhar: "\u21CB",
      lrhard: "\u296D",
      lrm: "\u200E",
      lrtri: "\u22BF",
      lsaquo: "\u2039",
      Lscr: "\u2112",
      lscr: "\u{1D4C1}",
      Lsh: "\u21B0",
      lsh: "\u21B0",
      lsim: "\u2272",
      lsime: "\u2A8D",
      lsimg: "\u2A8F",
      lsqb: "[",
      lsquo: "\u2018",
      lsquor: "\u201A",
      Lstrok: "\u0141",
      lstrok: "\u0142",
      Lt: "\u226A",
      LT: "<",
      lt: "<",
      ltcc: "\u2AA6",
      ltcir: "\u2A79",
      ltdot: "\u22D6",
      lthree: "\u22CB",
      ltimes: "\u22C9",
      ltlarr: "\u2976",
      ltquest: "\u2A7B",
      ltri: "\u25C3",
      ltrie: "\u22B4",
      ltrif: "\u25C2",
      ltrPar: "\u2996",
      lurdshar: "\u294A",
      luruhar: "\u2966",
      lvertneqq: "\u2268\uFE00",
      lvnE: "\u2268\uFE00",
      macr: "\xAF",
      male: "\u2642",
      malt: "\u2720",
      maltese: "\u2720",
      Map: "\u2905",
      map: "\u21A6",
      mapsto: "\u21A6",
      mapstodown: "\u21A7",
      mapstoleft: "\u21A4",
      mapstoup: "\u21A5",
      marker: "\u25AE",
      mcomma: "\u2A29",
      Mcy: "\u041C",
      mcy: "\u043C",
      mdash: "\u2014",
      mDDot: "\u223A",
      measuredangle: "\u2221",
      MediumSpace: "\u205F",
      Mellintrf: "\u2133",
      Mfr: "\u{1D510}",
      mfr: "\u{1D52A}",
      mho: "\u2127",
      micro: "\xB5",
      mid: "\u2223",
      midast: "*",
      midcir: "\u2AF0",
      middot: "\xB7",
      minus: "\u2212",
      minusb: "\u229F",
      minusd: "\u2238",
      minusdu: "\u2A2A",
      MinusPlus: "\u2213",
      mlcp: "\u2ADB",
      mldr: "\u2026",
      mnplus: "\u2213",
      models: "\u22A7",
      Mopf: "\u{1D544}",
      mopf: "\u{1D55E}",
      mp: "\u2213",
      Mscr: "\u2133",
      mscr: "\u{1D4C2}",
      mstpos: "\u223E",
      Mu: "\u039C",
      mu: "\u03BC",
      multimap: "\u22B8",
      mumap: "\u22B8",
      nabla: "\u2207",
      Nacute: "\u0143",
      nacute: "\u0144",
      nang: "\u2220\u20D2",
      nap: "\u2249",
      napE: "\u2A70\u0338",
      napid: "\u224B\u0338",
      napos: "\u0149",
      napprox: "\u2249",
      natur: "\u266E",
      natural: "\u266E",
      naturals: "\u2115",
      nbsp: "\xA0",
      nbump: "\u224E\u0338",
      nbumpe: "\u224F\u0338",
      ncap: "\u2A43",
      Ncaron: "\u0147",
      ncaron: "\u0148",
      Ncedil: "\u0145",
      ncedil: "\u0146",
      ncong: "\u2247",
      ncongdot: "\u2A6D\u0338",
      ncup: "\u2A42",
      Ncy: "\u041D",
      ncy: "\u043D",
      ndash: "\u2013",
      ne: "\u2260",
      nearhk: "\u2924",
      neArr: "\u21D7",
      nearr: "\u2197",
      nearrow: "\u2197",
      nedot: "\u2250\u0338",
      NegativeMediumSpace: "\u200B",
      NegativeThickSpace: "\u200B",
      NegativeThinSpace: "\u200B",
      NegativeVeryThinSpace: "\u200B",
      nequiv: "\u2262",
      nesear: "\u2928",
      nesim: "\u2242\u0338",
      NestedGreaterGreater: "\u226B",
      NestedLessLess: "\u226A",
      NewLine: "\n",
      nexist: "\u2204",
      nexists: "\u2204",
      Nfr: "\u{1D511}",
      nfr: "\u{1D52B}",
      ngE: "\u2267\u0338",
      nge: "\u2271",
      ngeq: "\u2271",
      ngeqq: "\u2267\u0338",
      ngeqslant: "\u2A7E\u0338",
      nges: "\u2A7E\u0338",
      nGg: "\u22D9\u0338",
      ngsim: "\u2275",
      nGt: "\u226B\u20D2",
      ngt: "\u226F",
      ngtr: "\u226F",
      nGtv: "\u226B\u0338",
      nhArr: "\u21CE",
      nharr: "\u21AE",
      nhpar: "\u2AF2",
      ni: "\u220B",
      nis: "\u22FC",
      nisd: "\u22FA",
      niv: "\u220B",
      NJcy: "\u040A",
      njcy: "\u045A",
      nlArr: "\u21CD",
      nlarr: "\u219A",
      nldr: "\u2025",
      nlE: "\u2266\u0338",
      nle: "\u2270",
      nLeftarrow: "\u21CD",
      nleftarrow: "\u219A",
      nLeftrightarrow: "\u21CE",
      nleftrightarrow: "\u21AE",
      nleq: "\u2270",
      nleqq: "\u2266\u0338",
      nleqslant: "\u2A7D\u0338",
      nles: "\u2A7D\u0338",
      nless: "\u226E",
      nLl: "\u22D8\u0338",
      nlsim: "\u2274",
      nLt: "\u226A\u20D2",
      nlt: "\u226E",
      nltri: "\u22EA",
      nltrie: "\u22EC",
      nLtv: "\u226A\u0338",
      nmid: "\u2224",
      NoBreak: "\u2060",
      NonBreakingSpace: "\xA0",
      Nopf: "\u2115",
      nopf: "\u{1D55F}",
      Not: "\u2AEC",
      not: "\xAC",
      NotCongruent: "\u2262",
      NotCupCap: "\u226D",
      NotDoubleVerticalBar: "\u2226",
      NotElement: "\u2209",
      NotEqual: "\u2260",
      NotEqualTilde: "\u2242\u0338",
      NotExists: "\u2204",
      NotGreater: "\u226F",
      NotGreaterEqual: "\u2271",
      NotGreaterFullEqual: "\u2267\u0338",
      NotGreaterGreater: "\u226B\u0338",
      NotGreaterLess: "\u2279",
      NotGreaterSlantEqual: "\u2A7E\u0338",
      NotGreaterTilde: "\u2275",
      NotHumpDownHump: "\u224E\u0338",
      NotHumpEqual: "\u224F\u0338",
      notin: "\u2209",
      notindot: "\u22F5\u0338",
      notinE: "\u22F9\u0338",
      notinva: "\u2209",
      notinvb: "\u22F7",
      notinvc: "\u22F6",
      NotLeftTriangle: "\u22EA",
      NotLeftTriangleBar: "\u29CF\u0338",
      NotLeftTriangleEqual: "\u22EC",
      NotLess: "\u226E",
      NotLessEqual: "\u2270",
      NotLessGreater: "\u2278",
      NotLessLess: "\u226A\u0338",
      NotLessSlantEqual: "\u2A7D\u0338",
      NotLessTilde: "\u2274",
      NotNestedGreaterGreater: "\u2AA2\u0338",
      NotNestedLessLess: "\u2AA1\u0338",
      notni: "\u220C",
      notniva: "\u220C",
      notnivb: "\u22FE",
      notnivc: "\u22FD",
      NotPrecedes: "\u2280",
      NotPrecedesEqual: "\u2AAF\u0338",
      NotPrecedesSlantEqual: "\u22E0",
      NotReverseElement: "\u220C",
      NotRightTriangle: "\u22EB",
      NotRightTriangleBar: "\u29D0\u0338",
      NotRightTriangleEqual: "\u22ED",
      NotSquareSubset: "\u228F\u0338",
      NotSquareSubsetEqual: "\u22E2",
      NotSquareSuperset: "\u2290\u0338",
      NotSquareSupersetEqual: "\u22E3",
      NotSubset: "\u2282\u20D2",
      NotSubsetEqual: "\u2288",
      NotSucceeds: "\u2281",
      NotSucceedsEqual: "\u2AB0\u0338",
      NotSucceedsSlantEqual: "\u22E1",
      NotSucceedsTilde: "\u227F\u0338",
      NotSuperset: "\u2283\u20D2",
      NotSupersetEqual: "\u2289",
      NotTilde: "\u2241",
      NotTildeEqual: "\u2244",
      NotTildeFullEqual: "\u2247",
      NotTildeTilde: "\u2249",
      NotVerticalBar: "\u2224",
      npar: "\u2226",
      nparallel: "\u2226",
      nparsl: "\u2AFD\u20E5",
      npart: "\u2202\u0338",
      npolint: "\u2A14",
      npr: "\u2280",
      nprcue: "\u22E0",
      npre: "\u2AAF\u0338",
      nprec: "\u2280",
      npreceq: "\u2AAF\u0338",
      nrArr: "\u21CF",
      nrarr: "\u219B",
      nrarrc: "\u2933\u0338",
      nrarrw: "\u219D\u0338",
      nRightarrow: "\u21CF",
      nrightarrow: "\u219B",
      nrtri: "\u22EB",
      nrtrie: "\u22ED",
      nsc: "\u2281",
      nsccue: "\u22E1",
      nsce: "\u2AB0\u0338",
      Nscr: "\u{1D4A9}",
      nscr: "\u{1D4C3}",
      nshortmid: "\u2224",
      nshortparallel: "\u2226",
      nsim: "\u2241",
      nsime: "\u2244",
      nsimeq: "\u2244",
      nsmid: "\u2224",
      nspar: "\u2226",
      nsqsube: "\u22E2",
      nsqsupe: "\u22E3",
      nsub: "\u2284",
      nsubE: "\u2AC5\u0338",
      nsube: "\u2288",
      nsubset: "\u2282\u20D2",
      nsubseteq: "\u2288",
      nsubseteqq: "\u2AC5\u0338",
      nsucc: "\u2281",
      nsucceq: "\u2AB0\u0338",
      nsup: "\u2285",
      nsupE: "\u2AC6\u0338",
      nsupe: "\u2289",
      nsupset: "\u2283\u20D2",
      nsupseteq: "\u2289",
      nsupseteqq: "\u2AC6\u0338",
      ntgl: "\u2279",
      Ntilde: "\xD1",
      ntilde: "\xF1",
      ntlg: "\u2278",
      ntriangleleft: "\u22EA",
      ntrianglelefteq: "\u22EC",
      ntriangleright: "\u22EB",
      ntrianglerighteq: "\u22ED",
      Nu: "\u039D",
      nu: "\u03BD",
      num: "#",
      numero: "\u2116",
      numsp: "\u2007",
      nvap: "\u224D\u20D2",
      nVDash: "\u22AF",
      nVdash: "\u22AE",
      nvDash: "\u22AD",
      nvdash: "\u22AC",
      nvge: "\u2265\u20D2",
      nvgt: ">\u20D2",
      nvHarr: "\u2904",
      nvinfin: "\u29DE",
      nvlArr: "\u2902",
      nvle: "\u2264\u20D2",
      nvlt: "<\u20D2",
      nvltrie: "\u22B4\u20D2",
      nvrArr: "\u2903",
      nvrtrie: "\u22B5\u20D2",
      nvsim: "\u223C\u20D2",
      nwarhk: "\u2923",
      nwArr: "\u21D6",
      nwarr: "\u2196",
      nwarrow: "\u2196",
      nwnear: "\u2927",
      Oacute: "\xD3",
      oacute: "\xF3",
      oast: "\u229B",
      ocir: "\u229A",
      Ocirc: "\xD4",
      ocirc: "\xF4",
      Ocy: "\u041E",
      ocy: "\u043E",
      odash: "\u229D",
      Odblac: "\u0150",
      odblac: "\u0151",
      odiv: "\u2A38",
      odot: "\u2299",
      odsold: "\u29BC",
      OElig: "\u0152",
      oelig: "\u0153",
      ofcir: "\u29BF",
      Ofr: "\u{1D512}",
      ofr: "\u{1D52C}",
      ogon: "\u02DB",
      Ograve: "\xD2",
      ograve: "\xF2",
      ogt: "\u29C1",
      ohbar: "\u29B5",
      ohm: "\u03A9",
      oint: "\u222E",
      olarr: "\u21BA",
      olcir: "\u29BE",
      olcross: "\u29BB",
      oline: "\u203E",
      olt: "\u29C0",
      Omacr: "\u014C",
      omacr: "\u014D",
      Omega: "\u03A9",
      omega: "\u03C9",
      Omicron: "\u039F",
      omicron: "\u03BF",
      omid: "\u29B6",
      ominus: "\u2296",
      Oopf: "\u{1D546}",
      oopf: "\u{1D560}",
      opar: "\u29B7",
      OpenCurlyDoubleQuote: "\u201C",
      OpenCurlyQuote: "\u2018",
      operp: "\u29B9",
      oplus: "\u2295",
      Or: "\u2A54",
      or: "\u2228",
      orarr: "\u21BB",
      ord: "\u2A5D",
      order: "\u2134",
      orderof: "\u2134",
      ordf: "\xAA",
      ordm: "\xBA",
      origof: "\u22B6",
      oror: "\u2A56",
      orslope: "\u2A57",
      orv: "\u2A5B",
      oS: "\u24C8",
      Oscr: "\u{1D4AA}",
      oscr: "\u2134",
      Oslash: "\xD8",
      oslash: "\xF8",
      osol: "\u2298",
      Otilde: "\xD5",
      otilde: "\xF5",
      Otimes: "\u2A37",
      otimes: "\u2297",
      otimesas: "\u2A36",
      Ouml: "\xD6",
      ouml: "\xF6",
      ovbar: "\u233D",
      OverBar: "\u203E",
      OverBrace: "\u23DE",
      OverBracket: "\u23B4",
      OverParenthesis: "\u23DC",
      par: "\u2225",
      para: "\xB6",
      parallel: "\u2225",
      parsim: "\u2AF3",
      parsl: "\u2AFD",
      part: "\u2202",
      PartialD: "\u2202",
      Pcy: "\u041F",
      pcy: "\u043F",
      percnt: "%",
      period: ".",
      permil: "\u2030",
      perp: "\u22A5",
      pertenk: "\u2031",
      Pfr: "\u{1D513}",
      pfr: "\u{1D52D}",
      Phi: "\u03A6",
      phi: "\u03C6",
      phiv: "\u03D5",
      phmmat: "\u2133",
      phone: "\u260E",
      Pi: "\u03A0",
      pi: "\u03C0",
      pitchfork: "\u22D4",
      piv: "\u03D6",
      planck: "\u210F",
      planckh: "\u210E",
      plankv: "\u210F",
      plus: "+",
      plusacir: "\u2A23",
      plusb: "\u229E",
      pluscir: "\u2A22",
      plusdo: "\u2214",
      plusdu: "\u2A25",
      pluse: "\u2A72",
      PlusMinus: "\xB1",
      plusmn: "\xB1",
      plussim: "\u2A26",
      plustwo: "\u2A27",
      pm: "\xB1",
      Poincareplane: "\u210C",
      pointint: "\u2A15",
      Popf: "\u2119",
      popf: "\u{1D561}",
      pound: "\xA3",
      Pr: "\u2ABB",
      pr: "\u227A",
      prap: "\u2AB7",
      prcue: "\u227C",
      prE: "\u2AB3",
      pre: "\u2AAF",
      prec: "\u227A",
      precapprox: "\u2AB7",
      preccurlyeq: "\u227C",
      Precedes: "\u227A",
      PrecedesEqual: "\u2AAF",
      PrecedesSlantEqual: "\u227C",
      PrecedesTilde: "\u227E",
      preceq: "\u2AAF",
      precnapprox: "\u2AB9",
      precneqq: "\u2AB5",
      precnsim: "\u22E8",
      precsim: "\u227E",
      Prime: "\u2033",
      prime: "\u2032",
      primes: "\u2119",
      prnap: "\u2AB9",
      prnE: "\u2AB5",
      prnsim: "\u22E8",
      prod: "\u220F",
      Product: "\u220F",
      profalar: "\u232E",
      profline: "\u2312",
      profsurf: "\u2313",
      prop: "\u221D",
      Proportion: "\u2237",
      Proportional: "\u221D",
      propto: "\u221D",
      prsim: "\u227E",
      prurel: "\u22B0",
      Pscr: "\u{1D4AB}",
      pscr: "\u{1D4C5}",
      Psi: "\u03A8",
      psi: "\u03C8",
      puncsp: "\u2008",
      Qfr: "\u{1D514}",
      qfr: "\u{1D52E}",
      qint: "\u2A0C",
      Qopf: "\u211A",
      qopf: "\u{1D562}",
      qprime: "\u2057",
      Qscr: "\u{1D4AC}",
      qscr: "\u{1D4C6}",
      quaternions: "\u210D",
      quatint: "\u2A16",
      quest: "?",
      questeq: "\u225F",
      QUOT: '"',
      quot: '"',
      rAarr: "\u21DB",
      race: "\u223D\u0331",
      Racute: "\u0154",
      racute: "\u0155",
      radic: "\u221A",
      raemptyv: "\u29B3",
      Rang: "\u27EB",
      rang: "\u27E9",
      rangd: "\u2992",
      range: "\u29A5",
      rangle: "\u27E9",
      raquo: "\xBB",
      Rarr: "\u21A0",
      rArr: "\u21D2",
      rarr: "\u2192",
      rarrap: "\u2975",
      rarrb: "\u21E5",
      rarrbfs: "\u2920",
      rarrc: "\u2933",
      rarrfs: "\u291E",
      rarrhk: "\u21AA",
      rarrlp: "\u21AC",
      rarrpl: "\u2945",
      rarrsim: "\u2974",
      Rarrtl: "\u2916",
      rarrtl: "\u21A3",
      rarrw: "\u219D",
      rAtail: "\u291C",
      ratail: "\u291A",
      ratio: "\u2236",
      rationals: "\u211A",
      RBarr: "\u2910",
      rBarr: "\u290F",
      rbarr: "\u290D",
      rbbrk: "\u2773",
      rbrace: "}",
      rbrack: "]",
      rbrke: "\u298C",
      rbrksld: "\u298E",
      rbrkslu: "\u2990",
      Rcaron: "\u0158",
      rcaron: "\u0159",
      Rcedil: "\u0156",
      rcedil: "\u0157",
      rceil: "\u2309",
      rcub: "}",
      Rcy: "\u0420",
      rcy: "\u0440",
      rdca: "\u2937",
      rdldhar: "\u2969",
      rdquo: "\u201D",
      rdquor: "\u201D",
      rdsh: "\u21B3",
      Re: "\u211C",
      real: "\u211C",
      realine: "\u211B",
      realpart: "\u211C",
      reals: "\u211D",
      rect: "\u25AD",
      REG: "\xAE",
      reg: "\xAE",
      ReverseElement: "\u220B",
      ReverseEquilibrium: "\u21CB",
      ReverseUpEquilibrium: "\u296F",
      rfisht: "\u297D",
      rfloor: "\u230B",
      Rfr: "\u211C",
      rfr: "\u{1D52F}",
      rHar: "\u2964",
      rhard: "\u21C1",
      rharu: "\u21C0",
      rharul: "\u296C",
      Rho: "\u03A1",
      rho: "\u03C1",
      rhov: "\u03F1",
      RightAngleBracket: "\u27E9",
      RightArrow: "\u2192",
      Rightarrow: "\u21D2",
      rightarrow: "\u2192",
      RightArrowBar: "\u21E5",
      RightArrowLeftArrow: "\u21C4",
      rightarrowtail: "\u21A3",
      RightCeiling: "\u2309",
      RightDoubleBracket: "\u27E7",
      RightDownTeeVector: "\u295D",
      RightDownVector: "\u21C2",
      RightDownVectorBar: "\u2955",
      RightFloor: "\u230B",
      rightharpoondown: "\u21C1",
      rightharpoonup: "\u21C0",
      rightleftarrows: "\u21C4",
      rightleftharpoons: "\u21CC",
      rightrightarrows: "\u21C9",
      rightsquigarrow: "\u219D",
      RightTee: "\u22A2",
      RightTeeArrow: "\u21A6",
      RightTeeVector: "\u295B",
      rightthreetimes: "\u22CC",
      RightTriangle: "\u22B3",
      RightTriangleBar: "\u29D0",
      RightTriangleEqual: "\u22B5",
      RightUpDownVector: "\u294F",
      RightUpTeeVector: "\u295C",
      RightUpVector: "\u21BE",
      RightUpVectorBar: "\u2954",
      RightVector: "\u21C0",
      RightVectorBar: "\u2953",
      ring: "\u02DA",
      risingdotseq: "\u2253",
      rlarr: "\u21C4",
      rlhar: "\u21CC",
      rlm: "\u200F",
      rmoust: "\u23B1",
      rmoustache: "\u23B1",
      rnmid: "\u2AEE",
      roang: "\u27ED",
      roarr: "\u21FE",
      robrk: "\u27E7",
      ropar: "\u2986",
      Ropf: "\u211D",
      ropf: "\u{1D563}",
      roplus: "\u2A2E",
      rotimes: "\u2A35",
      RoundImplies: "\u2970",
      rpar: ")",
      rpargt: "\u2994",
      rppolint: "\u2A12",
      rrarr: "\u21C9",
      Rrightarrow: "\u21DB",
      rsaquo: "\u203A",
      Rscr: "\u211B",
      rscr: "\u{1D4C7}",
      Rsh: "\u21B1",
      rsh: "\u21B1",
      rsqb: "]",
      rsquo: "\u2019",
      rsquor: "\u2019",
      rthree: "\u22CC",
      rtimes: "\u22CA",
      rtri: "\u25B9",
      rtrie: "\u22B5",
      rtrif: "\u25B8",
      rtriltri: "\u29CE",
      RuleDelayed: "\u29F4",
      ruluhar: "\u2968",
      rx: "\u211E",
      Sacute: "\u015A",
      sacute: "\u015B",
      sbquo: "\u201A",
      Sc: "\u2ABC",
      sc: "\u227B",
      scap: "\u2AB8",
      Scaron: "\u0160",
      scaron: "\u0161",
      sccue: "\u227D",
      scE: "\u2AB4",
      sce: "\u2AB0",
      Scedil: "\u015E",
      scedil: "\u015F",
      Scirc: "\u015C",
      scirc: "\u015D",
      scnap: "\u2ABA",
      scnE: "\u2AB6",
      scnsim: "\u22E9",
      scpolint: "\u2A13",
      scsim: "\u227F",
      Scy: "\u0421",
      scy: "\u0441",
      sdot: "\u22C5",
      sdotb: "\u22A1",
      sdote: "\u2A66",
      searhk: "\u2925",
      seArr: "\u21D8",
      searr: "\u2198",
      searrow: "\u2198",
      sect: "\xA7",
      semi: ";",
      seswar: "\u2929",
      setminus: "\u2216",
      setmn: "\u2216",
      sext: "\u2736",
      Sfr: "\u{1D516}",
      sfr: "\u{1D530}",
      sfrown: "\u2322",
      sharp: "\u266F",
      SHCHcy: "\u0429",
      shchcy: "\u0449",
      SHcy: "\u0428",
      shcy: "\u0448",
      ShortDownArrow: "\u2193",
      ShortLeftArrow: "\u2190",
      shortmid: "\u2223",
      shortparallel: "\u2225",
      ShortRightArrow: "\u2192",
      ShortUpArrow: "\u2191",
      shy: "\xAD",
      Sigma: "\u03A3",
      sigma: "\u03C3",
      sigmaf: "\u03C2",
      sigmav: "\u03C2",
      sim: "\u223C",
      simdot: "\u2A6A",
      sime: "\u2243",
      simeq: "\u2243",
      simg: "\u2A9E",
      simgE: "\u2AA0",
      siml: "\u2A9D",
      simlE: "\u2A9F",
      simne: "\u2246",
      simplus: "\u2A24",
      simrarr: "\u2972",
      slarr: "\u2190",
      SmallCircle: "\u2218",
      smallsetminus: "\u2216",
      smashp: "\u2A33",
      smeparsl: "\u29E4",
      smid: "\u2223",
      smile: "\u2323",
      smt: "\u2AAA",
      smte: "\u2AAC",
      smtes: "\u2AAC\uFE00",
      SOFTcy: "\u042C",
      softcy: "\u044C",
      sol: "/",
      solb: "\u29C4",
      solbar: "\u233F",
      Sopf: "\u{1D54A}",
      sopf: "\u{1D564}",
      spades: "\u2660",
      spadesuit: "\u2660",
      spar: "\u2225",
      sqcap: "\u2293",
      sqcaps: "\u2293\uFE00",
      sqcup: "\u2294",
      sqcups: "\u2294\uFE00",
      Sqrt: "\u221A",
      sqsub: "\u228F",
      sqsube: "\u2291",
      sqsubset: "\u228F",
      sqsubseteq: "\u2291",
      sqsup: "\u2290",
      sqsupe: "\u2292",
      sqsupset: "\u2290",
      sqsupseteq: "\u2292",
      squ: "\u25A1",
      Square: "\u25A1",
      square: "\u25A1",
      SquareIntersection: "\u2293",
      SquareSubset: "\u228F",
      SquareSubsetEqual: "\u2291",
      SquareSuperset: "\u2290",
      SquareSupersetEqual: "\u2292",
      SquareUnion: "\u2294",
      squarf: "\u25AA",
      squf: "\u25AA",
      srarr: "\u2192",
      Sscr: "\u{1D4AE}",
      sscr: "\u{1D4C8}",
      ssetmn: "\u2216",
      ssmile: "\u2323",
      sstarf: "\u22C6",
      Star: "\u22C6",
      star: "\u2606",
      starf: "\u2605",
      straightepsilon: "\u03F5",
      straightphi: "\u03D5",
      strns: "\xAF",
      Sub: "\u22D0",
      sub: "\u2282",
      subdot: "\u2ABD",
      subE: "\u2AC5",
      sube: "\u2286",
      subedot: "\u2AC3",
      submult: "\u2AC1",
      subnE: "\u2ACB",
      subne: "\u228A",
      subplus: "\u2ABF",
      subrarr: "\u2979",
      Subset: "\u22D0",
      subset: "\u2282",
      subseteq: "\u2286",
      subseteqq: "\u2AC5",
      SubsetEqual: "\u2286",
      subsetneq: "\u228A",
      subsetneqq: "\u2ACB",
      subsim: "\u2AC7",
      subsub: "\u2AD5",
      subsup: "\u2AD3",
      succ: "\u227B",
      succapprox: "\u2AB8",
      succcurlyeq: "\u227D",
      Succeeds: "\u227B",
      SucceedsEqual: "\u2AB0",
      SucceedsSlantEqual: "\u227D",
      SucceedsTilde: "\u227F",
      succeq: "\u2AB0",
      succnapprox: "\u2ABA",
      succneqq: "\u2AB6",
      succnsim: "\u22E9",
      succsim: "\u227F",
      SuchThat: "\u220B",
      Sum: "\u2211",
      sum: "\u2211",
      sung: "\u266A",
      Sup: "\u22D1",
      sup: "\u2283",
      sup1: "\xB9",
      sup2: "\xB2",
      sup3: "\xB3",
      supdot: "\u2ABE",
      supdsub: "\u2AD8",
      supE: "\u2AC6",
      supe: "\u2287",
      supedot: "\u2AC4",
      Superset: "\u2283",
      SupersetEqual: "\u2287",
      suphsol: "\u27C9",
      suphsub: "\u2AD7",
      suplarr: "\u297B",
      supmult: "\u2AC2",
      supnE: "\u2ACC",
      supne: "\u228B",
      supplus: "\u2AC0",
      Supset: "\u22D1",
      supset: "\u2283",
      supseteq: "\u2287",
      supseteqq: "\u2AC6",
      supsetneq: "\u228B",
      supsetneqq: "\u2ACC",
      supsim: "\u2AC8",
      supsub: "\u2AD4",
      supsup: "\u2AD6",
      swarhk: "\u2926",
      swArr: "\u21D9",
      swarr: "\u2199",
      swarrow: "\u2199",
      swnwar: "\u292A",
      szlig: "\xDF",
      Tab: "	",
      target: "\u2316",
      Tau: "\u03A4",
      tau: "\u03C4",
      tbrk: "\u23B4",
      Tcaron: "\u0164",
      tcaron: "\u0165",
      Tcedil: "\u0162",
      tcedil: "\u0163",
      Tcy: "\u0422",
      tcy: "\u0442",
      tdot: "\u20DB",
      telrec: "\u2315",
      Tfr: "\u{1D517}",
      tfr: "\u{1D531}",
      there4: "\u2234",
      Therefore: "\u2234",
      therefore: "\u2234",
      Theta: "\u0398",
      theta: "\u03B8",
      thetasym: "\u03D1",
      thetav: "\u03D1",
      thickapprox: "\u2248",
      thicksim: "\u223C",
      ThickSpace: "\u205F\u200A",
      thinsp: "\u2009",
      ThinSpace: "\u2009",
      thkap: "\u2248",
      thksim: "\u223C",
      THORN: "\xDE",
      thorn: "\xFE",
      Tilde: "\u223C",
      tilde: "\u02DC",
      TildeEqual: "\u2243",
      TildeFullEqual: "\u2245",
      TildeTilde: "\u2248",
      times: "\xD7",
      timesb: "\u22A0",
      timesbar: "\u2A31",
      timesd: "\u2A30",
      tint: "\u222D",
      toea: "\u2928",
      top: "\u22A4",
      topbot: "\u2336",
      topcir: "\u2AF1",
      Topf: "\u{1D54B}",
      topf: "\u{1D565}",
      topfork: "\u2ADA",
      tosa: "\u2929",
      tprime: "\u2034",
      TRADE: "\u2122",
      trade: "\u2122",
      triangle: "\u25B5",
      triangledown: "\u25BF",
      triangleleft: "\u25C3",
      trianglelefteq: "\u22B4",
      triangleq: "\u225C",
      triangleright: "\u25B9",
      trianglerighteq: "\u22B5",
      tridot: "\u25EC",
      trie: "\u225C",
      triminus: "\u2A3A",
      TripleDot: "\u20DB",
      triplus: "\u2A39",
      trisb: "\u29CD",
      tritime: "\u2A3B",
      trpezium: "\u23E2",
      Tscr: "\u{1D4AF}",
      tscr: "\u{1D4C9}",
      TScy: "\u0426",
      tscy: "\u0446",
      TSHcy: "\u040B",
      tshcy: "\u045B",
      Tstrok: "\u0166",
      tstrok: "\u0167",
      twixt: "\u226C",
      twoheadleftarrow: "\u219E",
      twoheadrightarrow: "\u21A0",
      Uacute: "\xDA",
      uacute: "\xFA",
      Uarr: "\u219F",
      uArr: "\u21D1",
      uarr: "\u2191",
      Uarrocir: "\u2949",
      Ubrcy: "\u040E",
      ubrcy: "\u045E",
      Ubreve: "\u016C",
      ubreve: "\u016D",
      Ucirc: "\xDB",
      ucirc: "\xFB",
      Ucy: "\u0423",
      ucy: "\u0443",
      udarr: "\u21C5",
      Udblac: "\u0170",
      udblac: "\u0171",
      udhar: "\u296E",
      ufisht: "\u297E",
      Ufr: "\u{1D518}",
      ufr: "\u{1D532}",
      Ugrave: "\xD9",
      ugrave: "\xF9",
      uHar: "\u2963",
      uharl: "\u21BF",
      uharr: "\u21BE",
      uhblk: "\u2580",
      ulcorn: "\u231C",
      ulcorner: "\u231C",
      ulcrop: "\u230F",
      ultri: "\u25F8",
      Umacr: "\u016A",
      umacr: "\u016B",
      uml: "\xA8",
      UnderBar: "_",
      UnderBrace: "\u23DF",
      UnderBracket: "\u23B5",
      UnderParenthesis: "\u23DD",
      Union: "\u22C3",
      UnionPlus: "\u228E",
      Uogon: "\u0172",
      uogon: "\u0173",
      Uopf: "\u{1D54C}",
      uopf: "\u{1D566}",
      UpArrow: "\u2191",
      Uparrow: "\u21D1",
      uparrow: "\u2191",
      UpArrowBar: "\u2912",
      UpArrowDownArrow: "\u21C5",
      UpDownArrow: "\u2195",
      Updownarrow: "\u21D5",
      updownarrow: "\u2195",
      UpEquilibrium: "\u296E",
      upharpoonleft: "\u21BF",
      upharpoonright: "\u21BE",
      uplus: "\u228E",
      UpperLeftArrow: "\u2196",
      UpperRightArrow: "\u2197",
      Upsi: "\u03D2",
      upsi: "\u03C5",
      upsih: "\u03D2",
      Upsilon: "\u03A5",
      upsilon: "\u03C5",
      UpTee: "\u22A5",
      UpTeeArrow: "\u21A5",
      upuparrows: "\u21C8",
      urcorn: "\u231D",
      urcorner: "\u231D",
      urcrop: "\u230E",
      Uring: "\u016E",
      uring: "\u016F",
      urtri: "\u25F9",
      Uscr: "\u{1D4B0}",
      uscr: "\u{1D4CA}",
      utdot: "\u22F0",
      Utilde: "\u0168",
      utilde: "\u0169",
      utri: "\u25B5",
      utrif: "\u25B4",
      uuarr: "\u21C8",
      Uuml: "\xDC",
      uuml: "\xFC",
      uwangle: "\u29A7",
      vangrt: "\u299C",
      varepsilon: "\u03F5",
      varkappa: "\u03F0",
      varnothing: "\u2205",
      varphi: "\u03D5",
      varpi: "\u03D6",
      varpropto: "\u221D",
      vArr: "\u21D5",
      varr: "\u2195",
      varrho: "\u03F1",
      varsigma: "\u03C2",
      varsubsetneq: "\u228A\uFE00",
      varsubsetneqq: "\u2ACB\uFE00",
      varsupsetneq: "\u228B\uFE00",
      varsupsetneqq: "\u2ACC\uFE00",
      vartheta: "\u03D1",
      vartriangleleft: "\u22B2",
      vartriangleright: "\u22B3",
      Vbar: "\u2AEB",
      vBar: "\u2AE8",
      vBarv: "\u2AE9",
      Vcy: "\u0412",
      vcy: "\u0432",
      VDash: "\u22AB",
      Vdash: "\u22A9",
      vDash: "\u22A8",
      vdash: "\u22A2",
      Vdashl: "\u2AE6",
      Vee: "\u22C1",
      vee: "\u2228",
      veebar: "\u22BB",
      veeeq: "\u225A",
      vellip: "\u22EE",
      Verbar: "\u2016",
      verbar: "|",
      Vert: "\u2016",
      vert: "|",
      VerticalBar: "\u2223",
      VerticalLine: "|",
      VerticalSeparator: "\u2758",
      VerticalTilde: "\u2240",
      VeryThinSpace: "\u200A",
      Vfr: "\u{1D519}",
      vfr: "\u{1D533}",
      vltri: "\u22B2",
      vnsub: "\u2282\u20D2",
      vnsup: "\u2283\u20D2",
      Vopf: "\u{1D54D}",
      vopf: "\u{1D567}",
      vprop: "\u221D",
      vrtri: "\u22B3",
      Vscr: "\u{1D4B1}",
      vscr: "\u{1D4CB}",
      vsubnE: "\u2ACB\uFE00",
      vsubne: "\u228A\uFE00",
      vsupnE: "\u2ACC\uFE00",
      vsupne: "\u228B\uFE00",
      Vvdash: "\u22AA",
      vzigzag: "\u299A",
      Wcirc: "\u0174",
      wcirc: "\u0175",
      wedbar: "\u2A5F",
      Wedge: "\u22C0",
      wedge: "\u2227",
      wedgeq: "\u2259",
      weierp: "\u2118",
      Wfr: "\u{1D51A}",
      wfr: "\u{1D534}",
      Wopf: "\u{1D54E}",
      wopf: "\u{1D568}",
      wp: "\u2118",
      wr: "\u2240",
      wreath: "\u2240",
      Wscr: "\u{1D4B2}",
      wscr: "\u{1D4CC}",
      xcap: "\u22C2",
      xcirc: "\u25EF",
      xcup: "\u22C3",
      xdtri: "\u25BD",
      Xfr: "\u{1D51B}",
      xfr: "\u{1D535}",
      xhArr: "\u27FA",
      xharr: "\u27F7",
      Xi: "\u039E",
      xi: "\u03BE",
      xlArr: "\u27F8",
      xlarr: "\u27F5",
      xmap: "\u27FC",
      xnis: "\u22FB",
      xodot: "\u2A00",
      Xopf: "\u{1D54F}",
      xopf: "\u{1D569}",
      xoplus: "\u2A01",
      xotime: "\u2A02",
      xrArr: "\u27F9",
      xrarr: "\u27F6",
      Xscr: "\u{1D4B3}",
      xscr: "\u{1D4CD}",
      xsqcup: "\u2A06",
      xuplus: "\u2A04",
      xutri: "\u25B3",
      xvee: "\u22C1",
      xwedge: "\u22C0",
      Yacute: "\xDD",
      yacute: "\xFD",
      YAcy: "\u042F",
      yacy: "\u044F",
      Ycirc: "\u0176",
      ycirc: "\u0177",
      Ycy: "\u042B",
      ycy: "\u044B",
      yen: "\xA5",
      Yfr: "\u{1D51C}",
      yfr: "\u{1D536}",
      YIcy: "\u0407",
      yicy: "\u0457",
      Yopf: "\u{1D550}",
      yopf: "\u{1D56A}",
      Yscr: "\u{1D4B4}",
      yscr: "\u{1D4CE}",
      YUcy: "\u042E",
      yucy: "\u044E",
      Yuml: "\u0178",
      yuml: "\xFF",
      Zacute: "\u0179",
      zacute: "\u017A",
      Zcaron: "\u017D",
      zcaron: "\u017E",
      Zcy: "\u0417",
      zcy: "\u0437",
      Zdot: "\u017B",
      zdot: "\u017C",
      zeetrf: "\u2128",
      ZeroWidthSpace: "\u200B",
      Zeta: "\u0396",
      zeta: "\u03B6",
      Zfr: "\u2128",
      zfr: "\u{1D537}",
      ZHcy: "\u0416",
      zhcy: "\u0436",
      zigrarr: "\u21DD",
      Zopf: "\u2124",
      zopf: "\u{1D56B}",
      Zscr: "\u{1D4B5}",
      zscr: "\u{1D4CF}",
      zwj: "\u200D",
      zwnj: "\u200C"
    });
    exports.entityMap = exports.HTML_ENTITIES;
  }
});

// node_modules/@xmldom/xmldom/lib/sax.js
var require_sax = __commonJS({
  "node_modules/@xmldom/xmldom/lib/sax.js"(exports) {
    "use strict";
    var conventions = require_conventions();
    var g = require_grammar();
    var errors = require_errors();
    var isHTMLEscapableRawTextElement = conventions.isHTMLEscapableRawTextElement;
    var isHTMLMimeType = conventions.isHTMLMimeType;
    var isHTMLRawTextElement = conventions.isHTMLRawTextElement;
    var hasOwn = conventions.hasOwn;
    var NAMESPACE = conventions.NAMESPACE;
    var ParseError2 = errors.ParseError;
    var DOMException = errors.DOMException;
    var S_TAG = 0;
    var S_ATTR = 1;
    var S_ATTR_SPACE = 2;
    var S_EQ = 3;
    var S_ATTR_NOQUOT_VALUE = 4;
    var S_ATTR_END = 5;
    var S_TAG_SPACE = 6;
    var S_TAG_CLOSE = 7;
    function XMLReader() {
    }
    XMLReader.prototype = {
      parse: function(source, defaultNSMap, entityMap) {
        var domBuilder = this.domBuilder;
        domBuilder.startDocument();
        _copy(defaultNSMap, defaultNSMap = /* @__PURE__ */ Object.create(null));
        parse2(source, defaultNSMap, entityMap, domBuilder, this.errorHandler);
        domBuilder.endDocument();
      }
    };
    var ENTITY_REG = /&#?\w+;?/g;
    function parse2(source, defaultNSMapCopy, entityMap, domBuilder, errorHandler) {
      var isHTML = isHTMLMimeType(domBuilder.mimeType);
      if (source.indexOf(g.UNICODE_REPLACEMENT_CHARACTER) >= 0) {
        errorHandler.warning("Unicode replacement character detected, source encoding issues?");
      }
      function fixedFromCharCode(code) {
        if (code > 65535) {
          code -= 65536;
          var surrogate1 = 55296 + (code >> 10), surrogate2 = 56320 + (code & 1023);
          return String.fromCharCode(surrogate1, surrogate2);
        } else {
          return String.fromCharCode(code);
        }
      }
      function entityReplacer(a2) {
        var complete = a2[a2.length - 1] === ";" ? a2 : a2 + ";";
        if (!isHTML && complete !== a2) {
          errorHandler.error("EntityRef: expecting ;");
          return a2;
        }
        var match = g.Reference.exec(complete);
        if (!match || match[0].length !== complete.length) {
          errorHandler.error("entity not matching Reference production: " + a2);
          return a2;
        }
        var k = complete.slice(1, -1);
        if (hasOwn(entityMap, k)) {
          return entityMap[k];
        } else if (k.charAt(0) === "#") {
          return fixedFromCharCode(parseInt(k.substring(1).replace("x", "0x")));
        } else {
          errorHandler.error("entity not found:" + a2);
          return a2;
        }
      }
      function appendText(end2) {
        if (end2 > start) {
          var xt = source.substring(start, end2).replace(ENTITY_REG, entityReplacer);
          locator && position(start);
          domBuilder.characters(xt, 0, end2 - start);
          start = end2;
        }
      }
      var lineStart = 0;
      var lineEnd = 0;
      var linePattern = /\r\n?|\n|$/g;
      var locator = domBuilder.locator;
      function position(p, m) {
        while (p >= lineEnd && (m = linePattern.exec(source))) {
          lineStart = lineEnd;
          lineEnd = m.index + m[0].length;
          locator.lineNumber++;
        }
        locator.columnNumber = p - lineStart + 1;
      }
      var parseStack = [{ currentNSMap: defaultNSMapCopy }];
      var unclosedTags = [];
      var start = 0;
      while (true) {
        try {
          var tagStart = source.indexOf("<", start);
          if (tagStart < 0) {
            if (!isHTML && unclosedTags.length > 0) {
              return errorHandler.fatalError("unclosed xml tag(s): " + unclosedTags.join(", "));
            }
            if (!source.substring(start).match(/^\s*$/)) {
              var doc = domBuilder.doc;
              var text = doc.createTextNode(source.substring(start));
              if (doc.documentElement) {
                return errorHandler.error("Extra content at the end of the document");
              }
              doc.appendChild(text);
              domBuilder.currentElement = text;
            }
            return;
          }
          if (tagStart > start) {
            var fromSource = source.substring(start, tagStart);
            if (!isHTML && unclosedTags.length === 0) {
              fromSource = fromSource.replace(new RegExp(g.S_OPT.source, "g"), "");
              fromSource && errorHandler.error("Unexpected content outside root element: '" + fromSource + "'");
            }
            appendText(tagStart);
          }
          switch (source.charAt(tagStart + 1)) {
            case "/":
              var end = source.indexOf(">", tagStart + 2);
              var tagNameRaw = source.substring(tagStart + 2, end > 0 ? end : void 0);
              if (!tagNameRaw) {
                return errorHandler.fatalError("end tag name missing");
              }
              var endTagNameStrict = g.reg("^", g.QName_group, g.S_OPT, "$");
              var tagNameMatch = end > 0 && endTagNameStrict.exec(tagNameRaw);
              if (!tagNameMatch) {
                var leadingTagNameMatch = end > 0 && g.reg("^", g.QName_group).exec(tagNameRaw);
                if (isHTML && leadingTagNameMatch) {
                  errorHandler.warning('end tag name contains invalid trailing characters: "' + tagNameRaw + '"');
                  tagNameMatch = leadingTagNameMatch;
                } else if (
                  // Backward compatibility, remove this whole `else if` arm in the next breaking release
                  // (XML then falls through to the `fatalError` below, for a clean mode split: XML fatal,
                  // HTML warning). A valid end-tag name followed by a line break and trailing content was
                  // silently accepted while `reg` still used the `m` flag; re-adding `m` here matches exactly
                  // those inputs, kept recoverable and reported.
                  leadingTagNameMatch && new RegExp(endTagNameStrict.source, endTagNameStrict.flags + "m").test(tagNameRaw)
                ) {
                  errorHandler.error('end tag name is followed by a line break and trailing content: "' + tagNameRaw + '"');
                  tagNameMatch = leadingTagNameMatch;
                } else {
                  return errorHandler.fatalError('end tag name contains invalid characters: "' + tagNameRaw + '"');
                }
              }
              if (!domBuilder.currentElement && !domBuilder.doc.documentElement) {
                return;
              }
              var currentTagName = unclosedTags[unclosedTags.length - 1] || domBuilder.currentElement.tagName || domBuilder.doc.documentElement.tagName || "";
              if (currentTagName !== tagNameMatch[1]) {
                var tagNameLower = tagNameMatch[1].toLowerCase();
                if (!isHTML || currentTagName.toLowerCase() !== tagNameLower) {
                  return errorHandler.fatalError('Opening and ending tag mismatch: "' + currentTagName + '" != "' + tagNameRaw + '"');
                }
              }
              var config = parseStack.pop();
              unclosedTags.pop();
              var localNSMap = config.localNSMap;
              domBuilder.endElement(config.uri, config.localName, currentTagName);
              if (localNSMap) {
                for (var prefix in localNSMap) {
                  if (hasOwn(localNSMap, prefix)) {
                    domBuilder.endPrefixMapping(prefix);
                  }
                }
              }
              end++;
              break;
            // end element
            case "?":
              locator && position(tagStart);
              end = parseProcessingInstruction(source, tagStart, domBuilder, errorHandler);
              break;
            case "!":
              locator && position(tagStart);
              end = parseDoctypeCommentOrCData(source, tagStart, domBuilder, errorHandler, isHTML);
              break;
            default:
              locator && position(tagStart);
              var el = new ElementAttributes();
              var currentNSMap = parseStack[parseStack.length - 1].currentNSMap;
              var end = parseElementStartPart(source, tagStart, el, currentNSMap, entityReplacer, errorHandler, isHTML);
              var len = el.length;
              if (!el.closed) {
                if (isHTML && conventions.isHTMLVoidElement(el.tagName)) {
                  el.closed = true;
                } else {
                  unclosedTags.push(el.tagName);
                }
              }
              if (locator && len) {
                var locator2 = copyLocator(locator, {});
                for (var i2 = 0; i2 < len; i2++) {
                  var a = el[i2];
                  position(a.offset);
                  a.locator = copyLocator(locator, {});
                }
                domBuilder.locator = locator2;
                if (appendElement(el, domBuilder, currentNSMap)) {
                  parseStack.push(el);
                }
                domBuilder.locator = locator;
              } else {
                if (appendElement(el, domBuilder, currentNSMap)) {
                  parseStack.push(el);
                }
              }
              if (isHTML && !el.closed) {
                end = parseHtmlSpecialContent(source, end, el.tagName, entityReplacer, domBuilder);
              } else {
                end++;
              }
          }
        } catch (e) {
          if (e instanceof ParseError2) {
            throw e;
          } else if (e instanceof DOMException) {
            return errorHandler.fatalError("Error constructing the DOM: " + e.name + ": " + e.message, e);
          }
          errorHandler.error("element parse error: " + e);
          end = -1;
        }
        if (end > start) {
          start = end;
        } else {
          appendText(Math.max(tagStart, start) + 1);
        }
      }
    }
    function copyLocator(f, t) {
      t.lineNumber = f.lineNumber;
      t.columnNumber = f.columnNumber;
      return t;
    }
    function parseElementStartPart(source, start, el, currentNSMap, entityReplacer, errorHandler, isHTML) {
      function addAttribute(qname, value2, startIndex) {
        if (hasOwn(el.attributeNames, qname)) {
          return errorHandler.fatalError("Attribute " + qname + " redefined");
        }
        if (!isHTML && value2.indexOf("<") >= 0) {
          return errorHandler.fatalError("Unescaped '<' not allowed in attributes values");
        }
        el.addValue(
          qname,
          // @see https://www.w3.org/TR/xml/#AVNormalize
          // since the xmldom sax parser does not "interpret" DTD the following is not implemented:
          // - recursive replacement of (DTD) entity references
          // - trimming and collapsing multiple spaces into a single one for attributes that are not of type CDATA
          value2.replace(/[\t\n\r]/g, " ").replace(ENTITY_REG, entityReplacer),
          startIndex
        );
      }
      var attrName;
      var value;
      var p = ++start;
      var s = S_TAG;
      while (true) {
        var c = source.charAt(p);
        if (s === S_TAG && c === "<") {
          throw new Error("unexpected < in tag name: " + source.slice(start, p));
        }
        switch (c) {
          case "=":
            if (s === S_ATTR) {
              attrName = source.slice(start, p);
              s = S_EQ;
            } else if (s === S_ATTR_SPACE) {
              s = S_EQ;
            } else {
              throw new Error("attribute equal must after attrName");
            }
            break;
          case "'":
          case '"':
            if (s === S_EQ || s === S_ATTR) {
              if (s === S_ATTR) {
                errorHandler.warning('attribute value must after "="');
                attrName = source.slice(start, p);
              }
              start = p + 1;
              p = source.indexOf(c, start);
              if (p > 0) {
                value = source.slice(start, p);
                addAttribute(attrName, value, start - 1);
                s = S_ATTR_END;
              } else {
                throw new Error("attribute value no end '" + c + "' match");
              }
            } else if (s == S_ATTR_NOQUOT_VALUE) {
              value = source.slice(start, p);
              addAttribute(attrName, value, start);
              errorHandler.warning('attribute "' + attrName + '" missed start quot(' + c + ")!!");
              start = p + 1;
              s = S_ATTR_END;
            } else {
              throw new Error('attribute value must after "="');
            }
            break;
          case "/":
            switch (s) {
              case S_TAG:
                el.setTagName(source.slice(start, p));
              case S_ATTR_END:
              case S_TAG_SPACE:
              case S_TAG_CLOSE:
                s = S_TAG_CLOSE;
                el.closed = true;
              case S_ATTR_NOQUOT_VALUE:
              case S_ATTR:
                break;
              case S_ATTR_SPACE:
                el.closed = true;
                break;
              //case S_EQ:
              default:
                throw new Error("attribute invalid close char('/')");
            }
            break;
          case "":
            errorHandler.error("unexpected end of input");
            if (s == S_TAG) {
              el.setTagName(source.slice(start, p));
            }
            return p;
          case ">":
            switch (s) {
              case S_TAG:
                el.setTagName(source.slice(start, p));
              case S_ATTR_END:
              case S_TAG_SPACE:
              case S_TAG_CLOSE:
                break;
              //normal
              case S_ATTR_NOQUOT_VALUE:
              //Compatible state
              case S_ATTR:
                value = source.slice(start, p);
                if (value.slice(-1) === "/") {
                  el.closed = true;
                  value = value.slice(0, -1);
                }
              case S_ATTR_SPACE:
                if (s === S_ATTR_SPACE) {
                  value = attrName;
                }
                if (s == S_ATTR_NOQUOT_VALUE) {
                  errorHandler.warning('attribute "' + value + '" missed quot(")!');
                  addAttribute(attrName, value, start);
                } else {
                  if (!isHTML) {
                    errorHandler.warning('attribute "' + value + '" missed value!! "' + value + '" instead!!');
                  }
                  addAttribute(value, value, start);
                }
                break;
              case S_EQ:
                if (!isHTML) {
                  return errorHandler.fatalError(`AttValue: ' or " expected`);
                }
            }
            return p;
          /*xml space '\x20' | #x9 | #xD | #xA; */
          case "\x80":
            c = " ";
          default:
            if (c <= " ") {
              switch (s) {
                case S_TAG:
                  el.setTagName(source.slice(start, p));
                  s = S_TAG_SPACE;
                  break;
                case S_ATTR:
                  attrName = source.slice(start, p);
                  s = S_ATTR_SPACE;
                  break;
                case S_ATTR_NOQUOT_VALUE:
                  var value = source.slice(start, p);
                  errorHandler.warning('attribute "' + value + '" missed quot(")!!');
                  addAttribute(attrName, value, start);
                case S_ATTR_END:
                  s = S_TAG_SPACE;
                  break;
              }
            } else {
              switch (s) {
                //case S_TAG:void();break;
                //case S_ATTR:void();break;
                //case S_ATTR_NOQUOT_VALUE:void();break;
                case S_ATTR_SPACE:
                  if (!isHTML) {
                    errorHandler.warning('attribute "' + attrName + '" missed value!! "' + attrName + '" instead2!!');
                  }
                  addAttribute(attrName, attrName, start);
                  start = p;
                  s = S_ATTR;
                  break;
                case S_ATTR_END:
                  errorHandler.warning('attribute space is required"' + attrName + '"!!');
                case S_TAG_SPACE:
                  s = S_ATTR;
                  start = p;
                  break;
                case S_EQ:
                  s = S_ATTR_NOQUOT_VALUE;
                  start = p;
                  break;
                case S_TAG_CLOSE:
                  throw new Error("elements closed character '/' and '>' must be connected to");
              }
            }
        }
        p++;
      }
    }
    function appendElement(el, domBuilder, currentNSMap) {
      var tagName = el.tagName;
      var localNSMap = null;
      var i2 = el.length;
      while (i2--) {
        var a = el[i2];
        var qName = a.qName;
        var value = a.value;
        var nsp = qName.indexOf(":");
        if (nsp > 0) {
          var prefix = a.prefix = qName.slice(0, nsp);
          var localName = qName.slice(nsp + 1);
          var nsPrefix = prefix === "xmlns" && localName;
        } else {
          localName = qName;
          prefix = null;
          nsPrefix = qName === "xmlns" && "";
        }
        a.localName = localName;
        if (nsPrefix !== false) {
          if (localNSMap == null) {
            localNSMap = /* @__PURE__ */ Object.create(null);
            currentNSMap = Object.create(currentNSMap);
          }
          currentNSMap[nsPrefix] = localNSMap[nsPrefix] = value;
          a.uri = NAMESPACE.XMLNS;
          domBuilder.startPrefixMapping(nsPrefix, value);
        }
      }
      var i2 = el.length;
      while (i2--) {
        a = el[i2];
        if (a.prefix) {
          if (a.prefix === "xml") {
            a.uri = NAMESPACE.XML;
          }
          if (a.prefix !== "xmlns") {
            a.uri = currentNSMap[a.prefix];
          }
        }
      }
      var nsp = tagName.indexOf(":");
      if (nsp > 0) {
        prefix = el.prefix = tagName.slice(0, nsp);
        localName = el.localName = tagName.slice(nsp + 1);
      } else {
        prefix = null;
        localName = el.localName = tagName;
      }
      var ns = el.uri = currentNSMap[prefix || ""];
      domBuilder.startElement(ns, localName, tagName, el);
      if (el.closed) {
        domBuilder.endElement(ns, localName, tagName);
        if (localNSMap) {
          for (prefix in localNSMap) {
            if (hasOwn(localNSMap, prefix)) {
              domBuilder.endPrefixMapping(prefix);
            }
          }
        }
      } else {
        el.currentNSMap = currentNSMap;
        el.localNSMap = localNSMap;
        return true;
      }
    }
    function parseHtmlSpecialContent(source, elStartEnd, tagName, entityReplacer, domBuilder) {
      var isEscapableRaw = isHTMLEscapableRawTextElement(tagName);
      if (isEscapableRaw || isHTMLRawTextElement(tagName)) {
        var closeTag = new RegExp("</" + tagName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + ">", "ig");
        closeTag.lastIndex = elStartEnd;
        var match = closeTag.exec(source);
        var elEndStart = match ? match.index : -1;
        if (elEndStart < 0) {
          return elStartEnd + 1;
        }
        var text = source.substring(elStartEnd + 1, elEndStart);
        if (isEscapableRaw) {
          text = text.replace(ENTITY_REG, entityReplacer);
        }
        domBuilder.characters(text, 0, text.length);
        return elEndStart;
      }
      return elStartEnd + 1;
    }
    function _copy(source, target) {
      for (var n in source) {
        if (hasOwn(source, n)) {
          target[n] = source[n];
        }
      }
    }
    function parseUtils(source, start) {
      var index = start;
      function char(n) {
        n = n || 0;
        return source.charAt(index + n);
      }
      function skip(n) {
        n = n || 1;
        index += n;
      }
      function skipBlanks() {
        var blanks = 0;
        while (index < source.length) {
          var c = char();
          if (c !== " " && c !== "\n" && c !== "	" && c !== "\r") {
            return blanks;
          }
          blanks++;
          skip();
        }
        return -1;
      }
      function substringFromIndex() {
        return source.substring(index);
      }
      function substringStartsWith(text) {
        return source.substring(index, index + text.length) === text;
      }
      function substringStartsWithCaseInsensitive(text) {
        return source.substring(index, index + text.length).toUpperCase() === text.toUpperCase();
      }
      function getMatch(args) {
        var expr = g.reg("^", args);
        var match = expr.exec(substringFromIndex());
        if (match) {
          skip(match[0].length);
          return match[0];
        }
        return null;
      }
      return {
        char,
        getIndex: function() {
          return index;
        },
        getMatch,
        getSource: function() {
          return source;
        },
        skip,
        skipBlanks,
        substringFromIndex,
        substringStartsWith,
        substringStartsWithCaseInsensitive
      };
    }
    function parseDoctypeInternalSubset(p, errorHandler) {
      function parsePI(p2, errorHandler2) {
        var match = g.PI.exec(p2.substringFromIndex());
        if (!match) {
          return errorHandler2.fatalError("processing instruction is not well-formed at position " + p2.getIndex());
        }
        if (match[1].toLowerCase() === "xml") {
          return errorHandler2.fatalError(
            "xml declaration is only allowed at the start of the document, but found at position " + p2.getIndex()
          );
        }
        p2.skip(match[0].length);
        return match[0];
      }
      var source = p.getSource();
      if (p.char() === "[") {
        p.skip(1);
        var intSubsetStart = p.getIndex();
        while (p.getIndex() < source.length) {
          p.skipBlanks();
          if (p.char() === "]") {
            var internalSubset = source.substring(intSubsetStart, p.getIndex());
            p.skip(1);
            return internalSubset;
          }
          var current = null;
          if (p.char() === "<" && p.char(1) === "!") {
            switch (p.char(2)) {
              case "E":
                if (p.char(3) === "L") {
                  current = p.getMatch(g.elementdecl);
                } else if (p.char(3) === "N") {
                  current = p.getMatch(g.EntityDecl);
                }
                break;
              case "A":
                current = p.getMatch(g.AttlistDecl);
                break;
              case "N":
                current = p.getMatch(g.NotationDecl);
                break;
              case "-":
                current = p.getMatch(g.Comment);
                break;
            }
          } else if (p.char() === "<" && p.char(1) === "?") {
            current = parsePI(p, errorHandler);
          } else if (p.char() === "%") {
            current = p.getMatch(g.PEReference);
          } else {
            return errorHandler.fatalError("Error detected in Markup declaration");
          }
          if (!current) {
            return errorHandler.fatalError("Error in internal subset at position " + p.getIndex());
          }
        }
        return errorHandler.fatalError("doctype internal subset is not well-formed, missing ]");
      }
    }
    function parseDoctypeCommentOrCData(source, start, domBuilder, errorHandler, isHTML) {
      var p = parseUtils(source, start);
      switch (isHTML ? p.char(2).toUpperCase() : p.char(2)) {
        case "-":
          var comment = p.getMatch(g.Comment);
          if (comment) {
            domBuilder.comment(comment, g.COMMENT_START.length, comment.length - g.COMMENT_START.length - g.COMMENT_END.length);
            return p.getIndex();
          } else {
            return errorHandler.fatalError("comment is not well-formed at position " + p.getIndex());
          }
        case "[":
          var cdata = p.getMatch(g.CDSect);
          if (cdata) {
            if (!isHTML && !domBuilder.currentElement) {
              return errorHandler.fatalError("CDATA outside of element");
            }
            domBuilder.startCDATA();
            domBuilder.characters(cdata, g.CDATA_START.length, cdata.length - g.CDATA_START.length - g.CDATA_END.length);
            domBuilder.endCDATA();
            return p.getIndex();
          } else {
            return errorHandler.fatalError("Invalid CDATA starting at position " + start);
          }
        case "D": {
          if (domBuilder.doc && domBuilder.doc.documentElement) {
            return errorHandler.fatalError("Doctype not allowed inside or after documentElement at position " + p.getIndex());
          }
          if (isHTML ? !p.substringStartsWithCaseInsensitive(g.DOCTYPE_DECL_START) : !p.substringStartsWith(g.DOCTYPE_DECL_START)) {
            return errorHandler.fatalError("Expected " + g.DOCTYPE_DECL_START + " at position " + p.getIndex());
          }
          p.skip(g.DOCTYPE_DECL_START.length);
          if (p.skipBlanks() < 1) {
            return errorHandler.fatalError("Expected whitespace after " + g.DOCTYPE_DECL_START + " at position " + p.getIndex());
          }
          var doctype = {
            name: void 0,
            publicId: void 0,
            systemId: void 0,
            internalSubset: void 0
          };
          doctype.name = p.getMatch(g.Name);
          if (!doctype.name)
            return errorHandler.fatalError("doctype name missing or contains unexpected characters at position " + p.getIndex());
          if (isHTML && doctype.name.toLowerCase() !== "html") {
            errorHandler.warning("Unexpected DOCTYPE in HTML document at position " + p.getIndex());
          }
          p.skipBlanks();
          if (p.substringStartsWith(g.PUBLIC) || p.substringStartsWith(g.SYSTEM)) {
            var match = g.ExternalID_match.exec(p.substringFromIndex());
            if (!match) {
              return errorHandler.fatalError("doctype external id is not well-formed at position " + p.getIndex());
            }
            if (match.groups.SystemLiteralOnly !== void 0) {
              doctype.systemId = match.groups.SystemLiteralOnly;
            } else {
              doctype.systemId = match.groups.SystemLiteral;
              doctype.publicId = match.groups.PubidLiteral;
            }
            p.skip(match[0].length);
          } else if (isHTML && p.substringStartsWithCaseInsensitive(g.SYSTEM)) {
            p.skip(g.SYSTEM.length);
            if (p.skipBlanks() < 1) {
              return errorHandler.fatalError("Expected whitespace after " + g.SYSTEM + " at position " + p.getIndex());
            }
            doctype.systemId = p.getMatch(g.ABOUT_LEGACY_COMPAT_SystemLiteral);
            if (!doctype.systemId) {
              return errorHandler.fatalError(
                "Expected " + g.ABOUT_LEGACY_COMPAT + " in single or double quotes after " + g.SYSTEM + " at position " + p.getIndex()
              );
            }
          }
          if (isHTML && doctype.systemId && !g.ABOUT_LEGACY_COMPAT_SystemLiteral.test(doctype.systemId)) {
            errorHandler.warning("Unexpected doctype.systemId in HTML document at position " + p.getIndex());
          }
          if (!isHTML) {
            p.skipBlanks();
            doctype.internalSubset = parseDoctypeInternalSubset(p, errorHandler);
          }
          p.skipBlanks();
          if (p.char() !== ">") {
            return errorHandler.fatalError("doctype not terminated with > at position " + p.getIndex());
          }
          p.skip(1);
          domBuilder.startDTD(doctype.name, doctype.publicId, doctype.systemId, doctype.internalSubset);
          domBuilder.endDTD();
          return p.getIndex();
        }
        default:
          return errorHandler.fatalError('Not well-formed XML starting with "<!" at position ' + start);
      }
    }
    function parseProcessingInstruction(source, start, domBuilder, errorHandler) {
      var match = source.substring(start).match(g.PI);
      if (!match) {
        return errorHandler.fatalError("Invalid processing instruction starting at position " + start);
      }
      if (match[1].toLowerCase() === "xml") {
        if (start > 0) {
          return errorHandler.fatalError(
            "processing instruction at position " + start + " is an xml declaration which is only at the start of the document"
          );
        }
        if (!g.XMLDecl.test(source.substring(start))) {
          return errorHandler.fatalError("xml declaration is not well-formed");
        }
      }
      domBuilder.processingInstruction(match[1], match[2]);
      return start + match[0].length;
    }
    function ElementAttributes() {
      this.attributeNames = /* @__PURE__ */ Object.create(null);
    }
    ElementAttributes.prototype = {
      setTagName: function(tagName) {
        if (!g.QName_exact.test(tagName)) {
          throw new Error("invalid tagName:" + tagName);
        }
        this.tagName = tagName;
      },
      addValue: function(qName, value, offset) {
        if (!g.QName_exact.test(qName)) {
          throw new Error("invalid attribute:" + qName);
        }
        this.attributeNames[qName] = this.length;
        this[this.length++] = { qName, value, offset };
      },
      length: 0,
      getLocalName: function(i2) {
        return this[i2].localName;
      },
      getLocator: function(i2) {
        return this[i2].locator;
      },
      getQName: function(i2) {
        return this[i2].qName;
      },
      getURI: function(i2) {
        return this[i2].uri;
      },
      getValue: function(i2) {
        return this[i2].value;
      }
      //	,getIndex:function(uri, localName)){
      //		if(localName){
      //
      //		}else{
      //			var qName = uri
      //		}
      //	},
      //	getValue:function(){return this.getValue(this.getIndex.apply(this,arguments))},
      //	getType:function(uri,localName){}
      //	getType:function(i){},
    };
    exports.XMLReader = XMLReader;
    exports.parseUtils = parseUtils;
    exports.parseDoctypeCommentOrCData = parseDoctypeCommentOrCData;
  }
});

// node_modules/@xmldom/xmldom/lib/dom-parser.js
var require_dom_parser = __commonJS({
  "node_modules/@xmldom/xmldom/lib/dom-parser.js"(exports) {
    "use strict";
    var conventions = require_conventions();
    var dom = require_dom();
    var errors = require_errors();
    var entities = require_entities();
    var sax = require_sax();
    var DOMImplementation = dom.DOMImplementation;
    var hasDefaultHTMLNamespace = conventions.hasDefaultHTMLNamespace;
    var isHTMLMimeType = conventions.isHTMLMimeType;
    var isValidMimeType = conventions.isValidMimeType;
    var MIME_TYPE = conventions.MIME_TYPE;
    var NAMESPACE = conventions.NAMESPACE;
    var ParseError2 = errors.ParseError;
    var XMLReader = sax.XMLReader;
    function normalizeLineEndings(input) {
      return input.replace(/\r[\n\u0085]/g, "\n").replace(/[\r\u0085\u2028\u2029]/g, "\n");
    }
    function DOMParser3(options) {
      options = options || {};
      if (options.locator === void 0) {
        options.locator = true;
      }
      this.assign = options.assign || conventions.assign;
      this.domHandler = options.domHandler || DOMHandler;
      this.onError = options.onError || options.errorHandler;
      if (options.errorHandler && typeof options.errorHandler !== "function") {
        throw new TypeError("errorHandler object is no longer supported, switch to onError!");
      } else if (options.errorHandler) {
        options.errorHandler("warning", "The `errorHandler` option has been deprecated, use `onError` instead!", this);
      }
      this.normalizeLineEndings = options.normalizeLineEndings || normalizeLineEndings;
      this.locator = !!options.locator;
      this.xmlns = this.assign(/* @__PURE__ */ Object.create(null), options.xmlns);
    }
    DOMParser3.prototype.parseFromString = function(source, mimeType) {
      if (!isValidMimeType(mimeType)) {
        throw new TypeError('DOMParser.parseFromString: the provided mimeType "' + mimeType + '" is not valid.');
      }
      var defaultNSMap = this.assign(/* @__PURE__ */ Object.create(null), this.xmlns);
      var entityMap = entities.XML_ENTITIES;
      var defaultNamespace = defaultNSMap[""] || null;
      if (hasDefaultHTMLNamespace(mimeType)) {
        entityMap = entities.HTML_ENTITIES;
        defaultNamespace = NAMESPACE.HTML;
      } else if (mimeType === MIME_TYPE.XML_SVG_IMAGE) {
        defaultNamespace = NAMESPACE.SVG;
      }
      defaultNSMap[""] = defaultNamespace;
      defaultNSMap.xml = defaultNSMap.xml || NAMESPACE.XML;
      var domBuilder = new this.domHandler({
        mimeType,
        defaultNamespace,
        onError: this.onError
      });
      var locator = this.locator ? {} : void 0;
      if (this.locator) {
        domBuilder.setDocumentLocator(locator);
      }
      var sax2 = new XMLReader();
      sax2.errorHandler = domBuilder;
      sax2.domBuilder = domBuilder;
      var isXml = !conventions.isHTMLMimeType(mimeType);
      if (isXml && typeof source !== "string") {
        sax2.errorHandler.fatalError("source is not a string");
      }
      sax2.parse(this.normalizeLineEndings(String(source)), defaultNSMap, entityMap);
      if (!domBuilder.doc.documentElement) {
        sax2.errorHandler.fatalError("missing root element");
      }
      return domBuilder.doc;
    };
    function DOMHandler(options) {
      var opt = options || {};
      this.mimeType = opt.mimeType || MIME_TYPE.XML_APPLICATION;
      this.defaultNamespace = opt.defaultNamespace || null;
      this.cdata = false;
      this.currentElement = void 0;
      this.doc = void 0;
      this.locator = void 0;
      this.onError = opt.onError;
    }
    function position(locator, node) {
      node.lineNumber = locator.lineNumber;
      node.columnNumber = locator.columnNumber;
    }
    DOMHandler.prototype = {
      /**
       * Either creates an XML or an HTML document and stores it under `this.doc`.
       * If it is an XML document, `this.defaultNamespace` is used to create it,
       * and it will not contain any `childNodes`.
       * If it is an HTML document, it will be created without any `childNodes`.
       *
       * @see http://www.saxproject.org/apidoc/org/xml/sax/ContentHandler.html
       */
      startDocument: function() {
        var impl = new DOMImplementation();
        this.doc = isHTMLMimeType(this.mimeType) ? impl.createHTMLDocument(false) : impl.createDocument(this.defaultNamespace, "");
      },
      startElement: function(namespaceURI, localName, qName, attrs) {
        var doc = this.doc;
        var el = doc.createElementNS(namespaceURI, qName || localName);
        var len = attrs.length;
        appendElement(this, el);
        this.currentElement = el;
        this.locator && position(this.locator, el);
        for (var i2 = 0; i2 < len; i2++) {
          var namespaceURI = attrs.getURI(i2);
          var value = attrs.getValue(i2);
          var qName = attrs.getQName(i2);
          var attr = doc.createAttributeNS(namespaceURI, qName);
          this.locator && position(attrs.getLocator(i2), attr);
          attr.value = attr.nodeValue = value;
          el.setAttributeNode(attr);
        }
      },
      endElement: function(namespaceURI, localName, qName) {
        this.currentElement = this.currentElement.parentNode;
      },
      startPrefixMapping: function(prefix, uri) {
      },
      endPrefixMapping: function(prefix) {
      },
      processingInstruction: function(target, data) {
        var ins = this.doc.createProcessingInstruction(target, data);
        this.locator && position(this.locator, ins);
        appendElement(this, ins);
      },
      ignorableWhitespace: function(ch, start, length) {
      },
      characters: function(chars, start, length) {
        chars = _toString.apply(this, arguments);
        if (chars) {
          if (this.cdata) {
            var charNode = this.doc.createCDATASection(chars);
          } else {
            var charNode = this.doc.createTextNode(chars);
          }
          if (this.currentElement) {
            this.currentElement.appendChild(charNode);
          } else if (/^\s*$/.test(chars)) {
            this.doc.appendChild(charNode);
          }
          this.locator && position(this.locator, charNode);
        }
      },
      skippedEntity: function(name) {
      },
      endDocument: function() {
        this.doc.normalize();
      },
      /**
       * Stores the locator to be able to set the `columnNumber` and `lineNumber`
       * on the created DOM nodes.
       *
       * @param {Locator} locator
       */
      setDocumentLocator: function(locator) {
        if (locator) {
          locator.lineNumber = 0;
        }
        this.locator = locator;
      },
      //LexicalHandler
      comment: function(chars, start, length) {
        chars = _toString.apply(this, arguments);
        var comm = this.doc.createComment(chars);
        this.locator && position(this.locator, comm);
        appendElement(this, comm);
      },
      startCDATA: function() {
        this.cdata = true;
      },
      endCDATA: function() {
        this.cdata = false;
      },
      startDTD: function(name, publicId, systemId, internalSubset) {
        var impl = this.doc.implementation;
        if (impl && impl.createDocumentType) {
          var dt = impl.createDocumentType(name, publicId, systemId, internalSubset);
          this.locator && position(this.locator, dt);
          appendElement(this, dt);
          this.doc.doctype = dt;
        }
      },
      reportError: function(level, message) {
        if (typeof this.onError === "function") {
          try {
            this.onError(level, message, this);
          } catch (e) {
            throw new ParseError2("Reporting " + level + ' "' + message + '" caused ' + e, this.locator);
          }
        } else {
          console.error("[xmldom " + level + "]	" + message, _locator(this.locator));
        }
      },
      /**
       * @see http://www.saxproject.org/apidoc/org/xml/sax/ErrorHandler.html
       */
      warning: function(message) {
        this.reportError("warning", message);
      },
      error: function(message) {
        this.reportError("error", message);
      },
      /**
       * This function reports a fatal error and throws a ParseError.
       *
       * @param {string} message
       * - The message to be used for reporting and throwing the error.
       * @param {Error} [cause]
       * The error that caused this fatal error, preserved as the thrown `ParseError`'s `cause`.
       * @returns {never}
       * This function always throws an error and never returns a value.
       * @throws {ParseError}
       * Always throws a ParseError with the provided message.
       */
      fatalError: function(message, cause) {
        this.reportError("fatalError", message);
        throw new ParseError2(message, this.locator, cause);
      }
    };
    function _locator(l) {
      if (l) {
        return "\n@#[line:" + l.lineNumber + ",col:" + l.columnNumber + "]";
      }
    }
    function _toString(chars, start, length) {
      if (typeof chars == "string") {
        return chars.substr(start, length);
      } else {
        if (chars.length >= start + length || start) {
          return new java.lang.String(chars, start, length) + "";
        }
        return chars;
      }
    }
    "endDTD,startEntity,endEntity,attributeDecl,elementDecl,externalEntityDecl,internalEntityDecl,resolveEntity,getExternalSubset,notationDecl,unparsedEntityDecl".replace(
      /\w+/g,
      function(key) {
        DOMHandler.prototype[key] = function() {
          return null;
        };
      }
    );
    function appendElement(handler, node) {
      if (!handler.currentElement) {
        handler.doc.appendChild(node);
      } else {
        handler.currentElement.appendChild(node);
      }
    }
    function onErrorStopParsing(level) {
      if (level === "error") throw "onErrorStopParsing";
    }
    function onWarningStopParsing() {
      throw "onWarningStopParsing";
    }
    exports.__DOMHandler = DOMHandler;
    exports.DOMParser = DOMParser3;
    exports.normalizeLineEndings = normalizeLineEndings;
    exports.onErrorStopParsing = onErrorStopParsing;
    exports.onWarningStopParsing = onWarningStopParsing;
  }
});

// node_modules/@xmldom/xmldom/lib/index.js
var require_lib = __commonJS({
  "node_modules/@xmldom/xmldom/lib/index.js"(exports) {
    "use strict";
    var conventions = require_conventions();
    exports.assign = conventions.assign;
    exports.hasDefaultHTMLNamespace = conventions.hasDefaultHTMLNamespace;
    exports.isHTMLMimeType = conventions.isHTMLMimeType;
    exports.isValidMimeType = conventions.isValidMimeType;
    exports.MIME_TYPE = conventions.MIME_TYPE;
    exports.NAMESPACE = conventions.NAMESPACE;
    var errors = require_errors();
    exports.DOMException = errors.DOMException;
    exports.DOMExceptionName = errors.DOMExceptionName;
    exports.ExceptionCode = errors.ExceptionCode;
    exports.ParseError = errors.ParseError;
    var dom = require_dom();
    exports.Attr = dom.Attr;
    exports.CDATASection = dom.CDATASection;
    exports.CharacterData = dom.CharacterData;
    exports.Comment = dom.Comment;
    exports.Document = dom.Document;
    exports.DocumentFragment = dom.DocumentFragment;
    exports.DocumentType = dom.DocumentType;
    exports.DOMImplementation = dom.DOMImplementation;
    exports.Element = dom.Element;
    exports.Entity = dom.Entity;
    exports.EntityReference = dom.EntityReference;
    exports.LiveNodeList = dom.LiveNodeList;
    exports.NamedNodeMap = dom.NamedNodeMap;
    exports.Node = dom.Node;
    exports.NodeList = dom.NodeList;
    exports.Notation = dom.Notation;
    exports.ProcessingInstruction = dom.ProcessingInstruction;
    exports.Text = dom.Text;
    exports.XMLSerializer = dom.XMLSerializer;
    var domParser = require_dom_parser();
    exports.DOMParser = domParser.DOMParser;
    exports.normalizeLineEndings = domParser.normalizeLineEndings;
    exports.onErrorStopParsing = domParser.onErrorStopParsing;
    exports.onWarningStopParsing = domParser.onWarningStopParsing;
  }
});

// xmldom-compat.mjs
var xmldom_compat_exports = {};
__export(xmldom_compat_exports, {
  DOMParser: () => DOMParser2
});
var xmldom, DOMParser2;
var init_xmldom_compat = __esm({
  "xmldom-compat.mjs"() {
    xmldom = __toESM(require_lib(), 1);
    __reExport(xmldom_compat_exports, __toESM(require_lib(), 1));
    DOMParser2 = class extends xmldom.DOMParser {
      constructor(options) {
        if (options && options.errorHandler && typeof options.errorHandler === "object" && !options.onError) {
          const handler = options.errorHandler;
          super({
            ...options,
            errorHandler: void 0,
            onError: (level, msg) => {
              if (level === "warning") return;
              const fn = handler[level] || handler.error || handler.fatalError;
              if (typeof fn === "function") {
                fn(new xmldom.ParseError(msg));
              }
            }
          });
        } else {
          super(options);
        }
      }
    };
  }
});

// node_modules/kdbxweb/lib/index.ts
var lib_exports = {};
__export(lib_exports, {
  BinaryStream: () => BinaryStream,
  ByteUtils: () => byte_utils_exports,
  ChaCha20: () => ChaCha20,
  Consts: () => consts_exports,
  Credentials: () => KdbxCredentials,
  CryptoEngine: () => crypto_engine_exports,
  HashedBlockTransform: () => hashed_block_transform_exports,
  HmacBlockTransform: () => hmac_block_transform_exports,
  Int64: () => Int64,
  Kdbx: () => Kdbx,
  KdbxBinaries: () => KdbxBinaries,
  KdbxContext: () => KdbxContext,
  KdbxCredentials: () => KdbxCredentials,
  KdbxCustomData: () => KdbxCustomData,
  KdbxDeletedObject: () => KdbxDeletedObject,
  KdbxEntry: () => KdbxEntry,
  KdbxError: () => KdbxError,
  KdbxFormat: () => KdbxFormat,
  KdbxGroup: () => KdbxGroup,
  KdbxHeader: () => KdbxHeader,
  KdbxMeta: () => KdbxMeta,
  KdbxTimes: () => KdbxTimes,
  KdbxUuid: () => KdbxUuid,
  KeyEncryptorAes: () => key_encryptor_aes_exports,
  KeyEncryptorKdf: () => key_encryptor_kdf_exports,
  ProtectSaltGenerator: () => ProtectSaltGenerator,
  ProtectedValue: () => ProtectedValue,
  Salsa20: () => Salsa20,
  VarDictionary: () => VarDictionary,
  XmlNames: () => xml_names_exports,
  XmlUtils: () => xml_utils_exports
});

// node_modules/kdbxweb/lib/crypto/chacha20.ts
var ChaCha20 = class {
  _sigmaWords = [1634760805, 857760878, 2036477234, 1797285236];
  _block = new Uint8Array(64);
  _blockUsed = 64;
  _x = new Uint32Array(16);
  _input;
  constructor(key, nonce) {
    const input = new Uint32Array(16);
    input[0] = this._sigmaWords[0];
    input[1] = this._sigmaWords[1];
    input[2] = this._sigmaWords[2];
    input[3] = this._sigmaWords[3];
    input[4] = u8to32le(key, 0);
    input[5] = u8to32le(key, 4);
    input[6] = u8to32le(key, 8);
    input[7] = u8to32le(key, 12);
    input[8] = u8to32le(key, 16);
    input[9] = u8to32le(key, 20);
    input[10] = u8to32le(key, 24);
    input[11] = u8to32le(key, 28);
    input[12] = 0;
    if (nonce.length === 12) {
      input[13] = u8to32le(nonce, 0);
      input[14] = u8to32le(nonce, 4);
      input[15] = u8to32le(nonce, 8);
    } else {
      input[13] = 0;
      input[14] = u8to32le(nonce, 0);
      input[15] = u8to32le(nonce, 4);
    }
    this._input = input;
  }
  getBytes(numberOfBytes) {
    const out = new Uint8Array(numberOfBytes);
    for (let i2 = 0; i2 < numberOfBytes; i2++) {
      if (this._blockUsed === 64) {
        this.generateBlock();
        this._blockUsed = 0;
      }
      out[i2] = this._block[this._blockUsed];
      this._blockUsed++;
    }
    return out;
  }
  generateBlock() {
    const input = this._input;
    const x2 = this._x;
    const block = this._block;
    x2.set(input);
    for (let i2 = 20; i2 > 0; i2 -= 2) {
      quarterRound(x2, 0, 4, 8, 12);
      quarterRound(x2, 1, 5, 9, 13);
      quarterRound(x2, 2, 6, 10, 14);
      quarterRound(x2, 3, 7, 11, 15);
      quarterRound(x2, 0, 5, 10, 15);
      quarterRound(x2, 1, 6, 11, 12);
      quarterRound(x2, 2, 7, 8, 13);
      quarterRound(x2, 3, 4, 9, 14);
    }
    for (let i2 = 16; i2--; ) {
      x2[i2] += input[i2];
    }
    for (let i2 = 16; i2--; ) {
      u32to8le(block, 4 * i2, x2[i2]);
    }
    input[12] += 1;
    if (!input[12]) {
      input[13] += 1;
    }
  }
  encrypt(data) {
    const length = data.length;
    const res = new Uint8Array(length);
    let pos = 0;
    const block = this._block;
    while (pos < length) {
      this.generateBlock();
      const blockLength = Math.min(length - pos, 64);
      for (let i2 = 0; i2 < blockLength; i2++) {
        res[pos] = data[pos] ^ block[i2];
        pos++;
      }
    }
    return res;
  }
};
function quarterRound(x2, a, b, c, d) {
  x2[a] += x2[b];
  x2[d] = rotate(x2[d] ^ x2[a], 16);
  x2[c] += x2[d];
  x2[b] = rotate(x2[b] ^ x2[c], 12);
  x2[a] += x2[b];
  x2[d] = rotate(x2[d] ^ x2[a], 8);
  x2[c] += x2[d];
  x2[b] = rotate(x2[b] ^ x2[c], 7);
}
function u8to32le(x2, i2) {
  return x2[i2] | x2[i2 + 1] << 8 | x2[i2 + 2] << 16 | x2[i2 + 3] << 24;
}
function u32to8le(x2, i2, u) {
  x2[i2] = u;
  u >>>= 8;
  x2[i2 + 1] = u;
  u >>>= 8;
  x2[i2 + 2] = u;
  u >>>= 8;
  x2[i2 + 3] = u;
}
function rotate(v, c) {
  return v << c | v >>> 32 - c;
}

// node_modules/kdbxweb/lib/crypto/crypto-engine.ts
var crypto_engine_exports = {};
__export(crypto_engine_exports, {
  AesCbc: () => AesCbc,
  Argon2TypeArgon2d: () => Argon2TypeArgon2d,
  Argon2TypeArgon2id: () => Argon2TypeArgon2id,
  argon2: () => argon2,
  chacha20: () => chacha20,
  createAesCbc: () => createAesCbc,
  hmacSha256: () => hmacSha256,
  random: () => random,
  setArgon2Impl: () => setArgon2Impl,
  sha256: () => sha256,
  sha512: () => sha512
});

// node_modules/kdbxweb/lib/errors/kdbx-error.ts
var KdbxError = class extends Error {
  code;
  constructor(code, message) {
    super("Error " + code + (message ? ": " + message : ""));
    this.name = "KdbxError";
    this.code = code;
  }
};

// node_modules/kdbxweb/lib/defs/consts.ts
var consts_exports = {};
__export(consts_exports, {
  AutoTypeObfuscationOptions: () => AutoTypeObfuscationOptions,
  CipherId: () => CipherId,
  CompressionAlgorithm: () => CompressionAlgorithm,
  CrsAlgorithm: () => CrsAlgorithm,
  Defaults: () => Defaults,
  ErrorCodes: () => ErrorCodes,
  Icons: () => Icons,
  KdfId: () => KdfId,
  Signatures: () => Signatures
});
var Signatures = {
  FileMagic: 2594363651,
  Sig2Kdbx: 3041655655,
  Sig2Kdb: 3041655653
};
var ErrorCodes = {
  NotImplemented: "NotImplemented",
  InvalidArg: "InvalidArg",
  BadSignature: "BadSignature",
  InvalidVersion: "InvalidVersion",
  Unsupported: "Unsupported",
  FileCorrupt: "FileCorrupt",
  InvalidKey: "InvalidKey",
  MergeError: "MergeError",
  InvalidState: "InvalidState"
};
var CompressionAlgorithm = {
  None: 0,
  GZip: 1
};
var CrsAlgorithm = {
  Null: 0,
  ArcFourVariant: 1,
  Salsa20: 2,
  ChaCha20: 3
};
var KdfId = {
  Argon2: "72Nt34wpREuR96mkA+MKDA==",
  Argon2d: "72Nt34wpREuR96mkA+MKDA==",
  Argon2id: "nimLGVbbR3OyPfw+xvCh5g==",
  Aes: "ydnzmmKKRGC/dA0IwYpP6g=="
};
var CipherId = {
  Aes: "McHy5r9xQ1C+WAUhavxa/w==",
  ChaCha20: "1gOKK4tvTLWlJDOaMdu1mg=="
};
var AutoTypeObfuscationOptions = {
  None: 0,
  UseClipboard: 1
};
var Defaults = {
  KeyEncryptionRounds: 3e5,
  MntncHistoryDays: 365,
  HistoryMaxItems: 10,
  HistoryMaxSize: 6 * 1024 * 1024,
  RecycleBinName: "Recycle Bin"
};
var Icons = {
  Key: 0,
  World: 1,
  Warning: 2,
  NetworkServer: 3,
  MarkedDirectory: 4,
  UserCommunication: 5,
  Parts: 6,
  Notepad: 7,
  WorldSocket: 8,
  Identity: 9,
  PaperReady: 10,
  Digicam: 11,
  IRCommunication: 12,
  MultiKeys: 13,
  Energy: 14,
  Scanner: 15,
  WorldStar: 16,
  CDRom: 17,
  Monitor: 18,
  EMail: 19,
  Configuration: 20,
  ClipboardReady: 21,
  PaperNew: 22,
  Screen: 23,
  EnergyCareful: 24,
  EMailBox: 25,
  Disk: 26,
  Drive: 27,
  PaperQ: 28,
  TerminalEncrypted: 29,
  Console: 30,
  Printer: 31,
  ProgramIcons: 32,
  Run: 33,
  Settings: 34,
  WorldComputer: 35,
  Archive: 36,
  Homebanking: 37,
  DriveWindows: 39,
  Clock: 39,
  EMailSearch: 40,
  PaperFlag: 41,
  Memory: 42,
  TrashBin: 43,
  Note: 44,
  Expired: 45,
  Info: 46,
  Package: 47,
  Folder: 48,
  FolderOpen: 49,
  FolderPackage: 50,
  LockOpen: 51,
  PaperLocked: 52,
  Checked: 53,
  Pen: 54,
  Thumbnail: 55,
  Book: 56,
  List: 57,
  UserKey: 58,
  Tool: 59,
  Home: 60,
  Star: 61,
  Tux: 62,
  Feather: 63,
  Apple: 64,
  Wiki: 65,
  Money: 66,
  Certificate: 67,
  BlackBerry: 68
};

// node_modules/kdbxweb/lib/utils/byte-utils.ts
var byte_utils_exports = {};
__export(byte_utils_exports, {
  arrayBufferEquals: () => arrayBufferEquals,
  arrayToBuffer: () => arrayToBuffer,
  base64ToBytes: () => base64ToBytes,
  bytesToBase64: () => bytesToBase64,
  bytesToHex: () => bytesToHex,
  bytesToString: () => bytesToString,
  hexToBytes: () => hexToBytes,
  stringToBytes: () => stringToBytes,
  zeroBuffer: () => zeroBuffer
});
var textEncoder = new TextEncoder();
var textDecoder = new TextDecoder();
function arrayBufferEquals(ab1, ab2) {
  if (ab1.byteLength !== ab2.byteLength) {
    return false;
  }
  const arr1 = new Uint8Array(ab1);
  const arr2 = new Uint8Array(ab2);
  for (let i2 = 0, len = arr1.length; i2 < len; i2++) {
    if (arr1[i2] !== arr2[i2]) {
      return false;
    }
  }
  return true;
}
function bytesToString(arr) {
  if (arr instanceof ArrayBuffer) {
    arr = new Uint8Array(arr);
  }
  return textDecoder.decode(arr);
}
function stringToBytes(str) {
  return textEncoder.encode(str);
}
function base64ToBytes(str) {
  if (typeof atob === "function") {
    const byteStr = atob(str);
    const arr = new Uint8Array(byteStr.length);
    for (let i2 = 0; i2 < byteStr.length; i2++) {
      arr[i2] = byteStr.charCodeAt(i2);
    }
    return arr;
  } else {
    const buffer = Buffer.from(str, "base64");
    return new Uint8Array(buffer);
  }
}
function bytesToBase64(arr) {
  const intArr = arr instanceof ArrayBuffer ? new Uint8Array(arr) : arr;
  if (typeof btoa === "function") {
    let str = "";
    for (let i2 = 0; i2 < intArr.length; i2++) {
      str += String.fromCharCode(intArr[i2]);
    }
    return btoa(str);
  } else {
    const buffer = Buffer.from(arr);
    return buffer.toString("base64");
  }
}
function hexToBytes(hex) {
  const arr = new Uint8Array(Math.ceil(hex.length / 2));
  for (let i2 = 0; i2 < arr.length; i2++) {
    arr[i2] = parseInt(hex.substr(i2 * 2, 2), 16);
  }
  return arr;
}
function bytesToHex(arr) {
  const intArr = arr instanceof ArrayBuffer ? new Uint8Array(arr) : arr;
  let str = "";
  for (let i2 = 0; i2 < intArr.length; i2++) {
    const byte = intArr[i2].toString(16);
    if (byte.length === 1) {
      str += "0";
    }
    str += byte;
  }
  return str;
}
function arrayToBuffer(arr) {
  if (arr instanceof ArrayBuffer) {
    return arr;
  }
  const ab = arr.buffer;
  if (arr.byteOffset === 0 && arr.byteLength === ab.byteLength) {
    return ab;
  }
  return arr.buffer.slice(arr.byteOffset, arr.byteOffset + arr.byteLength);
}
function zeroBuffer(arr) {
  const intArr = arr instanceof ArrayBuffer ? new Uint8Array(arr) : arr;
  intArr.fill(0);
}

// node_modules/kdbxweb/lib/crypto/crypto-engine.ts
import * as nodeCrypto from "crypto";
var EmptySha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
var EmptySha512 = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";
var MaxRandomQuota = 65536;
function sha256(data) {
  if (!data.byteLength) {
    return Promise.resolve(arrayToBuffer(hexToBytes(EmptySha256)));
  }
  if (global.crypto?.subtle) {
    return global.crypto.subtle.digest({ name: "SHA-256" }, data);
  } else {
    return new Promise((resolve) => {
      const sha = nodeCrypto.createHash("sha256");
      const hash = sha.update(Buffer.from(data)).digest();
      resolve(hash.buffer);
    });
  }
}
function sha512(data) {
  if (!data.byteLength) {
    return Promise.resolve(arrayToBuffer(hexToBytes(EmptySha512)));
  }
  if (global.crypto?.subtle) {
    return global.crypto.subtle.digest({ name: "SHA-512" }, data);
  } else {
    return new Promise((resolve) => {
      const sha = nodeCrypto.createHash("sha512");
      const hash = sha.update(Buffer.from(data)).digest();
      resolve(hash.buffer);
    });
  }
}
function hmacSha256(key, data) {
  if (global.crypto?.subtle) {
    const algo = { name: "HMAC", hash: { name: "SHA-256" } };
    return global.crypto.subtle.importKey("raw", key, algo, false, ["sign"]).then((subtleKey) => {
      return global.crypto.subtle.sign(algo, subtleKey, data);
    });
  } else {
    return new Promise((resolve) => {
      const hmac = nodeCrypto.createHmac("sha256", Buffer.from(key));
      const hash = hmac.update(Buffer.from(data)).digest();
      resolve(hash.buffer);
    });
  }
}
var AesCbc = class {
};
var AesCbcSubtle = class extends AesCbc {
  _key;
  get key() {
    if (!this._key) {
      throw new KdbxError(ErrorCodes.InvalidState, "no key");
    }
    return this._key;
  }
  importKey(key) {
    return global.crypto.subtle.importKey("raw", key, { name: "AES-CBC" }, false, ["encrypt", "decrypt"]).then((key2) => {
      this._key = key2;
    });
  }
  encrypt(data, iv) {
    return global.crypto.subtle.encrypt(
      { name: "AES-CBC", iv },
      this.key,
      data
    );
  }
  decrypt(data, iv) {
    return global.crypto.subtle.decrypt({ name: "AES-CBC", iv }, this.key, data).catch(() => {
      throw new KdbxError(ErrorCodes.InvalidKey, "invalid key");
    });
  }
};
var AesCbcNode = class extends AesCbc {
  _key;
  get key() {
    if (!this._key) {
      throw new KdbxError(ErrorCodes.InvalidState, "no key");
    }
    return this._key;
  }
  importKey(key) {
    this._key = key;
    return Promise.resolve();
  }
  encrypt(data, iv) {
    return Promise.resolve().then(() => {
      const cipher = nodeCrypto.createCipheriv(
        "aes-256-cbc",
        Buffer.from(this.key),
        Buffer.from(iv)
      );
      const block = cipher.update(Buffer.from(data));
      return arrayToBuffer(Buffer.concat([block, cipher.final()]));
    });
  }
  decrypt(data, iv) {
    return Promise.resolve().then(() => {
      const cipher = nodeCrypto.createDecipheriv(
        "aes-256-cbc",
        Buffer.from(this.key),
        Buffer.from(iv)
      );
      const block = cipher.update(Buffer.from(data));
      return arrayToBuffer(Buffer.concat([block, cipher.final()]));
    }).catch(() => {
      throw new KdbxError(ErrorCodes.InvalidKey, "invalid key");
    });
  }
};
function createAesCbc() {
  if (global.crypto?.subtle) {
    return new AesCbcSubtle();
  } else {
    return new AesCbcNode();
  }
}
function safeRandomWeb(len) {
  const randomBytes2 = new Uint8Array(len);
  while (len > 0) {
    let segmentSize = len % MaxRandomQuota;
    segmentSize = segmentSize > 0 ? segmentSize : MaxRandomQuota;
    const randomBytesSegment = new Uint8Array(segmentSize);
    global.crypto.getRandomValues(randomBytesSegment);
    len -= segmentSize;
    randomBytes2.set(randomBytesSegment, len);
  }
  return randomBytes2;
}
function random(len) {
  if (global.crypto?.subtle) {
    return safeRandomWeb(len);
  } else {
    return new Uint8Array(nodeCrypto.randomBytes(len));
  }
}
function chacha20(data, key, iv) {
  return Promise.resolve().then(() => {
    const algo = new ChaCha20(new Uint8Array(key), new Uint8Array(iv));
    return arrayToBuffer(algo.encrypt(new Uint8Array(data)));
  });
}
var Argon2TypeArgon2d = 0;
var Argon2TypeArgon2id = 2;
var argon2impl;
function argon2(password, salt, memory, iterations, length, parallelism, type, version) {
  if (argon2impl) {
    return argon2impl(
      password,
      salt,
      memory,
      iterations,
      length,
      parallelism,
      type,
      version
    ).then(arrayToBuffer);
  }
  return Promise.reject(new KdbxError(ErrorCodes.NotImplemented, "argon2 not implemented"));
}
function setArgon2Impl(impl) {
  argon2impl = impl;
}

// node_modules/kdbxweb/lib/crypto/hashed-block-transform.ts
var hashed_block_transform_exports = {};
__export(hashed_block_transform_exports, {
  decrypt: () => decrypt,
  encrypt: () => encrypt
});

// node_modules/kdbxweb/lib/utils/binary-stream.ts
var BinaryStream = class {
  _arrayBuffer;
  _dataView;
  _pos;
  _canExpand;
  constructor(arrayBuffer) {
    this._arrayBuffer = arrayBuffer || new ArrayBuffer(1024);
    this._dataView = new DataView(this._arrayBuffer);
    this._pos = 0;
    this._canExpand = !arrayBuffer;
  }
  get pos() {
    return this._pos;
  }
  get byteLength() {
    return this._arrayBuffer.byteLength;
  }
  readBytes(size) {
    const buffer = this._arrayBuffer.slice(this._pos, this._pos + size);
    this._pos += size;
    return buffer;
  }
  readBytesToEnd() {
    const size = this._arrayBuffer.byteLength - this._pos;
    return this.readBytes(size);
  }
  readBytesNoAdvance(startPos, endPos) {
    return this._arrayBuffer.slice(startPos, endPos);
  }
  writeBytes(bytes) {
    const arr = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes;
    this.checkCapacity(arr.length);
    new Uint8Array(this._arrayBuffer).set(arr, this._pos);
    this._pos += arr.length;
  }
  getWrittenBytes() {
    return this._arrayBuffer.slice(0, this._pos);
  }
  checkCapacity(addBytes) {
    const available = this._arrayBuffer.byteLength - this._pos;
    if (this._canExpand && available < addBytes) {
      let newLen = this._arrayBuffer.byteLength;
      const requestedLen = this._pos + addBytes;
      while (newLen < requestedLen) {
        newLen *= 2;
      }
      const newData = new Uint8Array(newLen);
      newData.set(new Uint8Array(this._arrayBuffer));
      this._arrayBuffer = newData.buffer;
      this._dataView = new DataView(this._arrayBuffer);
    }
  }
  getInt8() {
    const value = this._dataView.getInt8(this._pos);
    this._pos += 1;
    return value;
  }
  setInt8(value) {
    this.checkCapacity(1);
    this._dataView.setInt8(this._pos, value);
    this._pos += 1;
  }
  getUint8() {
    const value = this._dataView.getUint8(this._pos);
    this._pos += 1;
    return value;
  }
  setUint8(value) {
    this.checkCapacity(1);
    this._dataView.setUint8(this._pos, value);
    this._pos += 1;
  }
  getInt16(littleEndian) {
    const value = this._dataView.getInt16(this._pos, littleEndian);
    this._pos += 2;
    return value;
  }
  setInt16(value, littleEndian) {
    this.checkCapacity(2);
    this._dataView.setInt16(this._pos, value, littleEndian);
    this._pos += 2;
  }
  getUint16(littleEndian) {
    const value = this._dataView.getUint16(this._pos, littleEndian);
    this._pos += 2;
    return value;
  }
  setUint16(value, littleEndian) {
    this.checkCapacity(2);
    this._dataView.setUint16(this._pos, value, littleEndian);
    this._pos += 2;
  }
  getInt32(littleEndian) {
    const value = this._dataView.getInt32(this._pos, littleEndian);
    this._pos += 4;
    return value;
  }
  setInt32(value, littleEndian) {
    this.checkCapacity(4);
    this._dataView.setInt32(this._pos, value, littleEndian);
    this._pos += 4;
  }
  getUint32(littleEndian) {
    const value = this._dataView.getUint32(this._pos, littleEndian);
    this._pos += 4;
    return value;
  }
  setUint32(value, littleEndian) {
    this.checkCapacity(4);
    this._dataView.setUint32(this._pos, value, littleEndian);
    this._pos += 4;
  }
  getFloat32(littleEndian) {
    const value = this._dataView.getFloat32(this._pos, littleEndian);
    this._pos += 4;
    return value;
  }
  setFloat32(value, littleEndian) {
    this.checkCapacity(4);
    this._dataView.setFloat32(this._pos, value, littleEndian);
    this._pos += 4;
  }
  getFloat64(littleEndian) {
    const value = this._dataView.getFloat64(this._pos, littleEndian);
    this._pos += 8;
    return value;
  }
  setFloat64(value, littleEndian) {
    this.checkCapacity(8);
    this._dataView.setFloat64(this._pos, value, littleEndian);
    this._pos += 8;
  }
  getUint64(littleEndian) {
    let part1 = this.getUint32(littleEndian), part2 = this.getUint32(littleEndian);
    if (littleEndian) {
      part2 *= 4294967296;
    } else {
      part1 *= 4294967296;
    }
    return part1 + part2;
  }
  setUint64(value, littleEndian) {
    if (littleEndian) {
      this.setUint32(value & 4294967295, true);
      this.setUint32(Math.floor(value / 4294967296), true);
    } else {
      this.checkCapacity(8);
      this.setUint32(Math.floor(value / 4294967296), false);
      this.setUint32(value & 4294967295, false);
    }
  }
};

// node_modules/kdbxweb/lib/crypto/hashed-block-transform.ts
var BlockSize = 1024 * 1024;
function decrypt(data) {
  return Promise.resolve().then(() => {
    const stm = new BinaryStream(data);
    const buffers = [];
    let blockLength = 0, blockHash, totalLength = 0;
    const next = () => {
      stm.getUint32(true);
      blockHash = stm.readBytes(32);
      blockLength = stm.getUint32(true);
      if (blockLength > 0) {
        totalLength += blockLength;
        const blockData = stm.readBytes(blockLength);
        return sha256(blockData).then((calculatedHash) => {
          if (!arrayBufferEquals(calculatedHash, blockHash)) {
            throw new KdbxError(ErrorCodes.FileCorrupt, "invalid hash block");
          } else {
            buffers.push(blockData);
            return next();
          }
        });
      } else {
        const ret = new Uint8Array(totalLength);
        let offset = 0;
        for (let i2 = 0; i2 < buffers.length; i2++) {
          ret.set(new Uint8Array(buffers[i2]), offset);
          offset += buffers[i2].byteLength;
        }
        return Promise.resolve(ret.buffer);
      }
    };
    return next();
  });
}
function encrypt(data) {
  return Promise.resolve().then(() => {
    let bytesLeft = data.byteLength;
    let currentOffset = 0, blockIndex = 0, totalLength = 0;
    const buffers = [];
    const next = () => {
      if (bytesLeft > 0) {
        const blockLength = Math.min(BlockSize, bytesLeft);
        bytesLeft -= blockLength;
        const blockData = data.slice(currentOffset, currentOffset + blockLength);
        return sha256(blockData).then((blockHash) => {
          const blockBuffer = new ArrayBuffer(4 + 32 + 4);
          const stm = new BinaryStream(blockBuffer);
          stm.setUint32(blockIndex, true);
          stm.writeBytes(blockHash);
          stm.setUint32(blockLength, true);
          buffers.push(blockBuffer);
          totalLength += blockBuffer.byteLength;
          buffers.push(blockData);
          totalLength += blockData.byteLength;
          blockIndex++;
          currentOffset += blockLength;
          return next();
        });
      } else {
        const endBlockData = new ArrayBuffer(4 + 32 + 4);
        const view = new DataView(endBlockData);
        view.setUint32(0, blockIndex, true);
        buffers.push(endBlockData);
        totalLength += endBlockData.byteLength;
        const ret = new Uint8Array(totalLength);
        let offset = 0;
        for (let i2 = 0; i2 < buffers.length; i2++) {
          ret.set(new Uint8Array(buffers[i2]), offset);
          offset += buffers[i2].byteLength;
        }
        return Promise.resolve(ret.buffer);
      }
    };
    return next();
  });
}

// node_modules/kdbxweb/lib/crypto/hmac-block-transform.ts
var hmac_block_transform_exports = {};
__export(hmac_block_transform_exports, {
  decrypt: () => decrypt2,
  encrypt: () => encrypt2,
  getHmacKey: () => getHmacKey
});

// node_modules/kdbxweb/lib/utils/int64.ts
var Int64 = class _Int64 {
  lo;
  hi;
  constructor(lo = 0, hi = 0) {
    this.lo = lo;
    this.hi = hi;
  }
  get value() {
    if (this.hi) {
      if (this.hi >= 2097152) {
        throw new Error("too large number");
      }
      return this.hi * 4294967296 + this.lo;
    }
    return this.lo;
  }
  valueOf() {
    return this.value;
  }
  static from(value) {
    if (value > 9007199254740991) {
      throw new Error("too large number");
    }
    const lo = value >>> 0;
    const hi = (value - lo) / 4294967296 >>> 0;
    return new _Int64(lo, hi);
  }
};

// node_modules/kdbxweb/lib/crypto/hmac-block-transform.ts
var BlockSize2 = 1024 * 1024;
function getHmacKey(key, blockIndex) {
  const shaSrc = new Uint8Array(8 + key.byteLength);
  shaSrc.set(new Uint8Array(key), 8);
  const view = new DataView(shaSrc.buffer);
  view.setUint32(0, blockIndex.lo, true);
  view.setUint32(4, blockIndex.hi, true);
  return sha512(arrayToBuffer(shaSrc)).then((sha) => {
    zeroBuffer(shaSrc);
    return sha;
  });
}
function getBlockHmac(key, blockIndex, blockLength, blockData) {
  return getHmacKey(key, new Int64(blockIndex)).then((blockKey) => {
    const blockDataForHash = new Uint8Array(blockData.byteLength + 4 + 8);
    const blockDataForHashView = new DataView(blockDataForHash.buffer);
    blockDataForHash.set(new Uint8Array(blockData), 4 + 8);
    blockDataForHashView.setInt32(0, blockIndex, true);
    blockDataForHashView.setInt32(8, blockLength, true);
    return hmacSha256(blockKey, blockDataForHash.buffer);
  });
}
function decrypt2(data, key) {
  const stm = new BinaryStream(data);
  return Promise.resolve().then(() => {
    const buffers = [];
    let blockIndex = 0, blockLength = 0, blockHash, totalLength = 0;
    const next = () => {
      blockHash = stm.readBytes(32);
      blockLength = stm.getUint32(true);
      if (blockLength > 0) {
        totalLength += blockLength;
        const blockData = stm.readBytes(blockLength);
        return getBlockHmac(key, blockIndex, blockLength, blockData).then(
          (calculatedBlockHash) => {
            if (!arrayBufferEquals(calculatedBlockHash, blockHash)) {
              throw new KdbxError(ErrorCodes.FileCorrupt, "invalid hash block");
            } else {
              buffers.push(blockData);
              blockIndex++;
              return next();
            }
          }
        );
      } else {
        const ret = new Uint8Array(totalLength);
        let offset = 0;
        for (let i2 = 0; i2 < buffers.length; i2++) {
          ret.set(new Uint8Array(buffers[i2]), offset);
          offset += buffers[i2].byteLength;
        }
        return Promise.resolve(ret.buffer);
      }
    };
    return next();
  });
}
function encrypt2(data, key) {
  return Promise.resolve().then(() => {
    let bytesLeft = data.byteLength;
    let currentOffset = 0, blockIndex = 0, totalLength = 0;
    const buffers = [];
    const next = () => {
      const blockLength = Math.min(BlockSize2, bytesLeft);
      bytesLeft -= blockLength;
      const blockData = data.slice(currentOffset, currentOffset + blockLength);
      return getBlockHmac(key, blockIndex, blockLength, blockData).then((blockHash) => {
        const blockBuffer = new ArrayBuffer(32 + 4);
        const stm = new BinaryStream(blockBuffer);
        stm.writeBytes(blockHash);
        stm.setUint32(blockLength, true);
        buffers.push(blockBuffer);
        totalLength += blockBuffer.byteLength;
        if (blockData.byteLength > 0) {
          buffers.push(blockData);
          totalLength += blockData.byteLength;
          blockIndex++;
          currentOffset += blockLength;
          return next();
        } else {
          const ret = new Uint8Array(totalLength);
          let offset = 0;
          for (let i2 = 0; i2 < buffers.length; i2++) {
            ret.set(new Uint8Array(buffers[i2]), offset);
            offset += buffers[i2].byteLength;
          }
          return ret.buffer;
        }
      });
    };
    return next();
  });
}

// node_modules/kdbxweb/lib/crypto/key-encryptor-aes.ts
var key_encryptor_aes_exports = {};
__export(key_encryptor_aes_exports, {
  encrypt: () => encrypt3
});
var maxRoundsPreIteration = 1e4;
var aesBlockSize = 16;
var credentialSize = 32;
function encrypt3(credentials, key, rounds) {
  const algo = createAesCbc();
  return algo.importKey(arrayToBuffer(key)).then(() => {
    const resolvers = [];
    for (let idx = 0; idx < credentialSize; idx += aesBlockSize) {
      resolvers.push(
        encryptBlock(algo, credentials.subarray(idx, idx + aesBlockSize), rounds)
      );
    }
    return Promise.all(resolvers);
  }).then((results) => {
    const res = new Uint8Array(credentialSize);
    results.forEach((result, idx) => {
      const base = idx * aesBlockSize;
      for (let i2 = 0; i2 < aesBlockSize; ++i2) {
        res[i2 + base] = result[i2];
      }
      zeroBuffer(result);
    });
    return res;
  });
}
function encryptBlock(algo, iv, rounds) {
  let result = Promise.resolve(arrayToBuffer(iv));
  const buffer = new Uint8Array(aesBlockSize * Math.min(rounds, maxRoundsPreIteration));
  while (rounds > 0) {
    const currentRounds = Math.min(rounds, maxRoundsPreIteration);
    rounds -= currentRounds;
    const dataLen = aesBlockSize * currentRounds;
    const zeroData = buffer.length === dataLen ? buffer.buffer : arrayToBuffer(buffer.subarray(0, dataLen));
    result = encryptBlockBuffer(algo, result, zeroData);
  }
  return result.then((res) => {
    return new Uint8Array(res);
  });
}
function encryptBlockBuffer(algo, promisedIv, buffer) {
  return promisedIv.then((iv) => {
    return algo.encrypt(buffer, iv);
  }).then((buf) => {
    const res = arrayToBuffer(
      new Uint8Array(buf).subarray(-2 * aesBlockSize, -aesBlockSize)
    );
    zeroBuffer(buf);
    return res;
  });
}

// node_modules/kdbxweb/lib/crypto/key-encryptor-kdf.ts
var key_encryptor_kdf_exports = {};
__export(key_encryptor_kdf_exports, {
  encrypt: () => encrypt4
});
function encrypt4(key, kdfParams) {
  const uuid = kdfParams.get("$UUID");
  if (!uuid || !(uuid instanceof ArrayBuffer)) {
    return Promise.reject(new KdbxError(ErrorCodes.FileCorrupt, "no kdf uuid"));
  }
  const kdfUuid = bytesToBase64(uuid);
  switch (kdfUuid) {
    case KdfId.Argon2d:
      return encryptArgon2(key, kdfParams, Argon2TypeArgon2d);
    case KdfId.Argon2id:
      return encryptArgon2(key, kdfParams, Argon2TypeArgon2id);
    case KdfId.Aes:
      return encryptAes(key, kdfParams);
    default:
      return Promise.reject(new KdbxError(ErrorCodes.Unsupported, "bad kdf"));
  }
}
function encryptArgon2(key, kdfParams, argon2type) {
  const salt = kdfParams.get("S");
  if (!(salt instanceof ArrayBuffer) || salt.byteLength !== 32) {
    return Promise.reject(new KdbxError(ErrorCodes.FileCorrupt, "bad argon2 salt"));
  }
  const parallelism = toNumber(kdfParams.get("P"));
  if (typeof parallelism !== "number" || parallelism < 1) {
    return Promise.reject(new KdbxError(ErrorCodes.FileCorrupt, "bad argon2 parallelism"));
  }
  const iterations = toNumber(kdfParams.get("I"));
  if (typeof iterations !== "number" || iterations < 1) {
    return Promise.reject(new KdbxError(ErrorCodes.FileCorrupt, "bad argon2 iterations"));
  }
  const memory = toNumber(kdfParams.get("M"));
  if (typeof memory !== "number" || memory < 1 || memory % 1024 !== 0) {
    return Promise.reject(new KdbxError(ErrorCodes.FileCorrupt, "bad argon2 memory"));
  }
  const version = kdfParams.get("V");
  if (version !== 19 && version !== 16) {
    return Promise.reject(new KdbxError(ErrorCodes.FileCorrupt, "bad argon2 version"));
  }
  const secretKey = kdfParams.get("K");
  if (secretKey) {
    return Promise.reject(new KdbxError(ErrorCodes.Unsupported, "argon2 secret key"));
  }
  const assocData = kdfParams.get("A");
  if (assocData) {
    return Promise.reject(new KdbxError(ErrorCodes.Unsupported, "argon2 assoc data"));
  }
  return argon2(
    key,
    salt,
    memory / 1024,
    iterations,
    32,
    parallelism,
    argon2type,
    version
  );
}
function encryptAes(key, kdfParams) {
  const salt = kdfParams.get("S");
  if (!(salt instanceof ArrayBuffer) || salt.byteLength !== 32) {
    return Promise.reject(new KdbxError(ErrorCodes.FileCorrupt, "bad aes salt"));
  }
  const rounds = toNumber(kdfParams.get("R"));
  if (typeof rounds !== "number" || rounds < 1) {
    return Promise.reject(new KdbxError(ErrorCodes.FileCorrupt, "bad aes rounds"));
  }
  return encrypt3(new Uint8Array(key), new Uint8Array(salt), rounds).then(
    (key2) => {
      return sha256(key2).then((hash) => {
        zeroBuffer(key2);
        return hash;
      });
    }
  );
}
function toNumber(number) {
  if (typeof number === "number") {
    return number;
  } else if (number instanceof Int64) {
    return number.value;
  }
  return void 0;
}

// node_modules/kdbxweb/lib/crypto/salsa20.ts
var Salsa20 = class {
  _rounds = 20;
  _sigmaWords = [1634760805, 857760878, 2036477234, 1797285236];
  // State
  _keyWords = [];
  // key words
  _nonceWords = [0, 0];
  // nonce words
  _counterWords = [0, 0];
  // block counter words
  // Output buffer
  _block = new Uint8Array(64);
  // output block of 64 bytes
  _blockUsed = 64;
  // number of block bytes used
  constructor(key, nonce) {
    this.setKey(key);
    this.setNonce(nonce);
  }
  // setKey sets the key to the given 32-byte array.
  setKey(key) {
    for (let i2 = 0, j = 0; i2 < 8; i2++, j += 4) {
      this._keyWords[i2] = key[j] & 255 | (key[j + 1] & 255) << 8 | (key[j + 2] & 255) << 16 | (key[j + 3] & 255) << 24;
    }
    this.reset();
  }
  // setNonce sets the nonce to the given 8-byte array.
  setNonce(nonce) {
    this._nonceWords[0] = nonce[0] & 255 | (nonce[1] & 255) << 8 | (nonce[2] & 255) << 16 | (nonce[3] & 255) << 24;
    this._nonceWords[1] = nonce[4] & 255 | (nonce[5] & 255) << 8 | (nonce[6] & 255) << 16 | (nonce[7] & 255) << 24;
    this.reset();
  }
  // getBytes returns the next numberOfBytes bytes of stream.
  getBytes(numberOfBytes) {
    const out = new Uint8Array(numberOfBytes);
    for (let i2 = 0; i2 < numberOfBytes; i2++) {
      if (this._blockUsed === 64) {
        this.generateBlock();
        this.incrementCounter();
        this._blockUsed = 0;
      }
      out[i2] = this._block[this._blockUsed];
      this._blockUsed++;
    }
    return out;
  }
  getHexString(numberOfBytes) {
    const hex = [
      "0",
      "1",
      "2",
      "3",
      "4",
      "5",
      "6",
      "7",
      "8",
      "9",
      "a",
      "b",
      "c",
      "d",
      "e",
      "f"
    ];
    const out = [];
    const bytes = this.getBytes(numberOfBytes);
    for (let i2 = 0; i2 < bytes.length; i2++) {
      out.push(hex[bytes[i2] >> 4 & 15]);
      out.push(hex[bytes[i2] & 15]);
    }
    return out.join("");
  }
  reset() {
    this._counterWords[0] = 0;
    this._counterWords[1] = 0;
    this._blockUsed = 64;
  }
  incrementCounter() {
    this._counterWords[0] = this._counterWords[0] + 1 & 4294967295;
    if (this._counterWords[0] === 0) {
      this._counterWords[1] = this._counterWords[1] + 1 & 4294967295;
    }
  }
  // _generateBlock generates 64 bytes from key, nonce, and counter,
  // and puts the result into this.block.
  generateBlock() {
    const j0 = this._sigmaWords[0], j1 = this._keyWords[0], j2 = this._keyWords[1], j3 = this._keyWords[2], j4 = this._keyWords[3], j5 = this._sigmaWords[1], j6 = this._nonceWords[0], j7 = this._nonceWords[1], j8 = this._counterWords[0], j9 = this._counterWords[1], j10 = this._sigmaWords[2], j11 = this._keyWords[4], j12 = this._keyWords[5], j13 = this._keyWords[6], j14 = this._keyWords[7], j15 = this._sigmaWords[3];
    let x0 = j0, x1 = j1, x2 = j2, x3 = j3, x4 = j4, x5 = j5, x6 = j6, x7 = j7, x8 = j8, x9 = j9, x10 = j10, x11 = j11, x12 = j12, x13 = j13, x14 = j14, x15 = j15;
    let u;
    for (let i2 = 0; i2 < this._rounds; i2 += 2) {
      u = x0 + x12;
      x4 ^= u << 7 | u >>> 32 - 7;
      u = x4 + x0;
      x8 ^= u << 9 | u >>> 32 - 9;
      u = x8 + x4;
      x12 ^= u << 13 | u >>> 32 - 13;
      u = x12 + x8;
      x0 ^= u << 18 | u >>> 32 - 18;
      u = x5 + x1;
      x9 ^= u << 7 | u >>> 32 - 7;
      u = x9 + x5;
      x13 ^= u << 9 | u >>> 32 - 9;
      u = x13 + x9;
      x1 ^= u << 13 | u >>> 32 - 13;
      u = x1 + x13;
      x5 ^= u << 18 | u >>> 32 - 18;
      u = x10 + x6;
      x14 ^= u << 7 | u >>> 32 - 7;
      u = x14 + x10;
      x2 ^= u << 9 | u >>> 32 - 9;
      u = x2 + x14;
      x6 ^= u << 13 | u >>> 32 - 13;
      u = x6 + x2;
      x10 ^= u << 18 | u >>> 32 - 18;
      u = x15 + x11;
      x3 ^= u << 7 | u >>> 32 - 7;
      u = x3 + x15;
      x7 ^= u << 9 | u >>> 32 - 9;
      u = x7 + x3;
      x11 ^= u << 13 | u >>> 32 - 13;
      u = x11 + x7;
      x15 ^= u << 18 | u >>> 32 - 18;
      u = x0 + x3;
      x1 ^= u << 7 | u >>> 32 - 7;
      u = x1 + x0;
      x2 ^= u << 9 | u >>> 32 - 9;
      u = x2 + x1;
      x3 ^= u << 13 | u >>> 32 - 13;
      u = x3 + x2;
      x0 ^= u << 18 | u >>> 32 - 18;
      u = x5 + x4;
      x6 ^= u << 7 | u >>> 32 - 7;
      u = x6 + x5;
      x7 ^= u << 9 | u >>> 32 - 9;
      u = x7 + x6;
      x4 ^= u << 13 | u >>> 32 - 13;
      u = x4 + x7;
      x5 ^= u << 18 | u >>> 32 - 18;
      u = x10 + x9;
      x11 ^= u << 7 | u >>> 32 - 7;
      u = x11 + x10;
      x8 ^= u << 9 | u >>> 32 - 9;
      u = x8 + x11;
      x9 ^= u << 13 | u >>> 32 - 13;
      u = x9 + x8;
      x10 ^= u << 18 | u >>> 32 - 18;
      u = x15 + x14;
      x12 ^= u << 7 | u >>> 32 - 7;
      u = x12 + x15;
      x13 ^= u << 9 | u >>> 32 - 9;
      u = x13 + x12;
      x14 ^= u << 13 | u >>> 32 - 13;
      u = x14 + x13;
      x15 ^= u << 18 | u >>> 32 - 18;
    }
    x0 += j0;
    x1 += j1;
    x2 += j2;
    x3 += j3;
    x4 += j4;
    x5 += j5;
    x6 += j6;
    x7 += j7;
    x8 += j8;
    x9 += j9;
    x10 += j10;
    x11 += j11;
    x12 += j12;
    x13 += j13;
    x14 += j14;
    x15 += j15;
    this._block[0] = x0 >>> 0 & 255;
    this._block[1] = x0 >>> 8 & 255;
    this._block[2] = x0 >>> 16 & 255;
    this._block[3] = x0 >>> 24 & 255;
    this._block[4] = x1 >>> 0 & 255;
    this._block[5] = x1 >>> 8 & 255;
    this._block[6] = x1 >>> 16 & 255;
    this._block[7] = x1 >>> 24 & 255;
    this._block[8] = x2 >>> 0 & 255;
    this._block[9] = x2 >>> 8 & 255;
    this._block[10] = x2 >>> 16 & 255;
    this._block[11] = x2 >>> 24 & 255;
    this._block[12] = x3 >>> 0 & 255;
    this._block[13] = x3 >>> 8 & 255;
    this._block[14] = x3 >>> 16 & 255;
    this._block[15] = x3 >>> 24 & 255;
    this._block[16] = x4 >>> 0 & 255;
    this._block[17] = x4 >>> 8 & 255;
    this._block[18] = x4 >>> 16 & 255;
    this._block[19] = x4 >>> 24 & 255;
    this._block[20] = x5 >>> 0 & 255;
    this._block[21] = x5 >>> 8 & 255;
    this._block[22] = x5 >>> 16 & 255;
    this._block[23] = x5 >>> 24 & 255;
    this._block[24] = x6 >>> 0 & 255;
    this._block[25] = x6 >>> 8 & 255;
    this._block[26] = x6 >>> 16 & 255;
    this._block[27] = x6 >>> 24 & 255;
    this._block[28] = x7 >>> 0 & 255;
    this._block[29] = x7 >>> 8 & 255;
    this._block[30] = x7 >>> 16 & 255;
    this._block[31] = x7 >>> 24 & 255;
    this._block[32] = x8 >>> 0 & 255;
    this._block[33] = x8 >>> 8 & 255;
    this._block[34] = x8 >>> 16 & 255;
    this._block[35] = x8 >>> 24 & 255;
    this._block[36] = x9 >>> 0 & 255;
    this._block[37] = x9 >>> 8 & 255;
    this._block[38] = x9 >>> 16 & 255;
    this._block[39] = x9 >>> 24 & 255;
    this._block[40] = x10 >>> 0 & 255;
    this._block[41] = x10 >>> 8 & 255;
    this._block[42] = x10 >>> 16 & 255;
    this._block[43] = x10 >>> 24 & 255;
    this._block[44] = x11 >>> 0 & 255;
    this._block[45] = x11 >>> 8 & 255;
    this._block[46] = x11 >>> 16 & 255;
    this._block[47] = x11 >>> 24 & 255;
    this._block[48] = x12 >>> 0 & 255;
    this._block[49] = x12 >>> 8 & 255;
    this._block[50] = x12 >>> 16 & 255;
    this._block[51] = x12 >>> 24 & 255;
    this._block[52] = x13 >>> 0 & 255;
    this._block[53] = x13 >>> 8 & 255;
    this._block[54] = x13 >>> 16 & 255;
    this._block[55] = x13 >>> 24 & 255;
    this._block[56] = x14 >>> 0 & 255;
    this._block[57] = x14 >>> 8 & 255;
    this._block[58] = x14 >>> 16 & 255;
    this._block[59] = x14 >>> 24 & 255;
    this._block[60] = x15 >>> 0 & 255;
    this._block[61] = x15 >>> 8 & 255;
    this._block[62] = x15 >>> 16 & 255;
    this._block[63] = x15 >>> 24 & 255;
  }
};

// node_modules/kdbxweb/lib/crypto/protect-salt-generator.ts
var SalsaNonce = new Uint8Array([232, 48, 9, 75, 151, 32, 93, 42]);
var ProtectSaltGenerator = class _ProtectSaltGenerator {
  _algo;
  constructor(algo) {
    this._algo = algo;
  }
  getSalt(len) {
    return arrayToBuffer(this._algo.getBytes(len));
  }
  static create(key, crsAlgorithm) {
    switch (crsAlgorithm) {
      case CrsAlgorithm.Salsa20:
        return sha256(arrayToBuffer(key)).then((hash) => {
          const key2 = new Uint8Array(hash);
          const algo = new Salsa20(key2, SalsaNonce);
          return new _ProtectSaltGenerator(algo);
        });
      case CrsAlgorithm.ChaCha20:
        return sha512(arrayToBuffer(key)).then((hash) => {
          const key2 = new Uint8Array(hash, 0, 32);
          const nonce = new Uint8Array(hash, 32, 12);
          const algo = new ChaCha20(key2, nonce);
          return new _ProtectSaltGenerator(algo);
        });
      default:
        return Promise.reject(new KdbxError(ErrorCodes.Unsupported, "crsAlgorithm"));
    }
  }
};

// node_modules/kdbxweb/lib/crypto/protected-value.ts
var ProtectedValue = class _ProtectedValue {
  value;
  salt;
  constructor(value, salt) {
    this.value = new Uint8Array(value);
    this.salt = new Uint8Array(salt);
  }
  toString() {
    return bytesToBase64(this.value);
  }
  static fromString(str) {
    const bytes = stringToBytes(str), salt = random(bytes.length);
    for (let i2 = 0, len = bytes.length; i2 < len; i2++) {
      bytes[i2] ^= salt[i2];
    }
    return new _ProtectedValue(arrayToBuffer(bytes), arrayToBuffer(salt));
  }
  toBase64() {
    const binary = this.getBinary();
    const base64 = bytesToBase64(binary);
    zeroBuffer(binary);
    return base64;
  }
  static fromBase64(base64) {
    const bytes = base64ToBytes(base64);
    return _ProtectedValue.fromBinary(bytes);
  }
  /**
   * Keep in mind that you're passing the ownership of this array, the contents will be destroyed
   */
  static fromBinary(binary) {
    const bytes = new Uint8Array(binary), salt = random(bytes.length);
    for (let i2 = 0, len = bytes.length; i2 < len; i2++) {
      bytes[i2] ^= salt[i2];
    }
    return new _ProtectedValue(arrayToBuffer(bytes), arrayToBuffer(salt));
  }
  includes(str) {
    if (str.length === 0) {
      return false;
    }
    const source = this.value, salt = this.salt, search = stringToBytes(str), sourceLen = source.length, searchLen = search.length, maxPos = sourceLen - searchLen;
    src: for (let sourceIx = 0; sourceIx <= maxPos; sourceIx++) {
      for (let searchIx = 0; searchIx < searchLen; searchIx++) {
        if ((source[sourceIx + searchIx] ^ salt[sourceIx + searchIx]) !== search[searchIx]) {
          continue src;
        }
      }
      return true;
    }
    return false;
  }
  getHash() {
    const binary = arrayToBuffer(this.getBinary());
    return sha256(binary).then((hash) => {
      zeroBuffer(binary);
      return hash;
    });
  }
  getText() {
    return bytesToString(this.getBinary());
  }
  getBinary() {
    const value = this.value, salt = this.salt;
    const bytes = new Uint8Array(value.byteLength);
    for (let i2 = bytes.length - 1; i2 >= 0; i2--) {
      bytes[i2] = value[i2] ^ salt[i2];
    }
    return bytes;
  }
  setSalt(newSalt) {
    const newSaltArr = new Uint8Array(newSalt);
    const value = this.value, salt = this.salt;
    for (let i2 = 0, len = value.length; i2 < len; i2++) {
      value[i2] = value[i2] ^ salt[i2] ^ newSaltArr[i2];
      salt[i2] = newSaltArr[i2];
    }
  }
  clone() {
    return new _ProtectedValue(this.value, this.salt);
  }
  get byteLength() {
    return this.value.byteLength;
  }
};

// node_modules/kdbxweb/lib/defs/xml-names.ts
var xml_names_exports = {};
__export(xml_names_exports, {
  Attr: () => Attr,
  Elem: () => Elem,
  Val: () => Val
});
var Elem = {
  DocNode: "KeePassFile",
  Meta: "Meta",
  Root: "Root",
  Group: "Group",
  Entry: "Entry",
  Generator: "Generator",
  HeaderHash: "HeaderHash",
  SettingsChanged: "SettingsChanged",
  DbName: "DatabaseName",
  DbNameChanged: "DatabaseNameChanged",
  DbDesc: "DatabaseDescription",
  DbDescChanged: "DatabaseDescriptionChanged",
  DbDefaultUser: "DefaultUserName",
  DbDefaultUserChanged: "DefaultUserNameChanged",
  DbMntncHistoryDays: "MaintenanceHistoryDays",
  DbColor: "Color",
  DbKeyChanged: "MasterKeyChanged",
  DbKeyChangeRec: "MasterKeyChangeRec",
  DbKeyChangeForce: "MasterKeyChangeForce",
  RecycleBinEnabled: "RecycleBinEnabled",
  RecycleBinUuid: "RecycleBinUUID",
  RecycleBinChanged: "RecycleBinChanged",
  EntryTemplatesGroup: "EntryTemplatesGroup",
  EntryTemplatesGroupChanged: "EntryTemplatesGroupChanged",
  HistoryMaxItems: "HistoryMaxItems",
  HistoryMaxSize: "HistoryMaxSize",
  LastSelectedGroup: "LastSelectedGroup",
  LastTopVisibleGroup: "LastTopVisibleGroup",
  MemoryProt: "MemoryProtection",
  ProtTitle: "ProtectTitle",
  ProtUserName: "ProtectUserName",
  ProtPassword: "ProtectPassword",
  ProtUrl: "ProtectURL",
  ProtNotes: "ProtectNotes",
  CustomIcons: "CustomIcons",
  CustomIconItem: "Icon",
  CustomIconItemID: "UUID",
  CustomIconItemData: "Data",
  CustomIconItemName: "Name",
  AutoType: "AutoType",
  History: "History",
  Name: "Name",
  Notes: "Notes",
  Uuid: "UUID",
  Icon: "IconID",
  CustomIconID: "CustomIconUUID",
  FgColor: "ForegroundColor",
  BgColor: "BackgroundColor",
  OverrideUrl: "OverrideURL",
  Times: "Times",
  Tags: "Tags",
  QualityCheck: "QualityCheck",
  PreviousParentGroup: "PreviousParentGroup",
  CreationTime: "CreationTime",
  LastModTime: "LastModificationTime",
  LastAccessTime: "LastAccessTime",
  ExpiryTime: "ExpiryTime",
  Expires: "Expires",
  UsageCount: "UsageCount",
  LocationChanged: "LocationChanged",
  GroupDefaultAutoTypeSeq: "DefaultAutoTypeSequence",
  EnableAutoType: "EnableAutoType",
  EnableSearching: "EnableSearching",
  String: "String",
  Binary: "Binary",
  Key: "Key",
  Value: "Value",
  AutoTypeEnabled: "Enabled",
  AutoTypeObfuscation: "DataTransferObfuscation",
  AutoTypeDefaultSeq: "DefaultSequence",
  AutoTypeItem: "Association",
  Window: "Window",
  KeystrokeSequence: "KeystrokeSequence",
  Binaries: "Binaries",
  IsExpanded: "IsExpanded",
  LastTopVisibleEntry: "LastTopVisibleEntry",
  DeletedObjects: "DeletedObjects",
  DeletedObject: "DeletedObject",
  DeletionTime: "DeletionTime",
  CustomData: "CustomData",
  StringDictExItem: "Item"
};
var Attr = {
  Id: "ID",
  Ref: "Ref",
  Protected: "Protected",
  ProtectedInMemPlainXml: "ProtectInMemory",
  Compressed: "Compressed"
};
var Val = {
  False: "False",
  True: "True"
};

// node_modules/kdbxweb/lib/utils/xml-utils.ts
var xml_utils_exports = {};
__export(xml_utils_exports, {
  addChildNode: () => addChildNode,
  create: () => create,
  getBoolean: () => getBoolean,
  getBytes: () => getBytes,
  getChildNode: () => getChildNode,
  getDate: () => getDate,
  getNumber: () => getNumber,
  getProtectedBinary: () => getProtectedBinary,
  getProtectedText: () => getProtectedText,
  getTags: () => getTags,
  getText: () => getText,
  getUuid: () => getUuid,
  parse: () => parse,
  protectPlainValues: () => protectPlainValues,
  protectUnprotectedValues: () => protectUnprotectedValues,
  serialize: () => serialize,
  setBoolean: () => setBoolean,
  setBytes: () => setBytes,
  setDate: () => setDate,
  setNumber: () => setNumber,
  setProtectedBinary: () => setProtectedBinary,
  setProtectedText: () => setProtectedText,
  setProtectedValues: () => setProtectedValues,
  setTags: () => setTags,
  setText: () => setText,
  setUuid: () => setUuid,
  strToBoolean: () => strToBoolean,
  traverse: () => traverse,
  unprotectValues: () => unprotectValues,
  updateProtectedValuesSalt: () => updateProtectedValuesSalt
});

// node_modules/fflate/esm/index.mjs
import { createRequire } from "module";
var require2 = createRequire("/");
var _a;
var Worker;
var isMarkedAsUntransferable;
try {
  _a = require2("worker_threads"), Worker = _a.Worker, isMarkedAsUntransferable = _a.isMarkedAsUntransferable;
} catch (e) {
}
var u8 = Uint8Array;
var u16 = Uint16Array;
var i32 = Int32Array;
var fleb = new u8([
  0,
  0,
  0,
  0,
  0,
  0,
  0,
  0,
  1,
  1,
  1,
  1,
  2,
  2,
  2,
  2,
  3,
  3,
  3,
  3,
  4,
  4,
  4,
  4,
  5,
  5,
  5,
  5,
  0,
  /* unused */
  0,
  0,
  /* impossible */
  0
]);
var fdeb = new u8([
  0,
  0,
  0,
  0,
  1,
  1,
  2,
  2,
  3,
  3,
  4,
  4,
  5,
  5,
  6,
  6,
  7,
  7,
  8,
  8,
  9,
  9,
  10,
  10,
  11,
  11,
  12,
  12,
  13,
  13,
  /* unused */
  0,
  0
]);
var clim = new u8([16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]);
var freb = function(eb, start) {
  var b = new u16(31);
  for (var i2 = 0; i2 < 31; ++i2) {
    b[i2] = start += 1 << eb[i2 - 1];
  }
  var r = new i32(b[30]);
  for (var i2 = 1; i2 < 30; ++i2) {
    for (var j = b[i2]; j < b[i2 + 1]; ++j) {
      r[j] = j - b[i2] << 5 | i2;
    }
  }
  return { b, r };
};
var _a = freb(fleb, 2);
var fl = _a.b;
var revfl = _a.r;
fl[28] = 258, revfl[258] = 28;
var _b = freb(fdeb, 0);
var fd = _b.b;
var revfd = _b.r;
var rev = new u16(32768);
for (i = 0; i < 32768; ++i) {
  x = (i & 43690) >> 1 | (i & 21845) << 1;
  x = (x & 52428) >> 2 | (x & 13107) << 2;
  x = (x & 61680) >> 4 | (x & 3855) << 4;
  rev[i] = ((x & 65280) >> 8 | (x & 255) << 8) >> 1;
}
var x;
var i;
var hMap = (function(cd, mb, r) {
  var s = cd.length;
  var i2 = 0;
  var l = new u16(mb);
  for (; i2 < s; ++i2) {
    if (cd[i2])
      ++l[cd[i2] - 1];
  }
  var le = new u16(mb);
  for (i2 = 1; i2 < mb; ++i2) {
    le[i2] = le[i2 - 1] + l[i2 - 1] << 1;
  }
  var co;
  if (r) {
    co = new u16(1 << mb);
    var rvb = 15 - mb;
    for (i2 = 0; i2 < s; ++i2) {
      if (cd[i2]) {
        var sv = i2 << 4 | cd[i2];
        var r_1 = mb - cd[i2];
        var v = le[cd[i2] - 1]++ << r_1;
        for (var m = v | (1 << r_1) - 1; v <= m; ++v) {
          co[rev[v] >> rvb] = sv;
        }
      }
    }
  } else {
    co = new u16(s);
    for (i2 = 0; i2 < s; ++i2) {
      if (cd[i2]) {
        co[i2] = rev[le[cd[i2] - 1]++] >> 15 - cd[i2];
      }
    }
  }
  return co;
});
var flt = new u8(288);
for (i = 0; i < 144; ++i)
  flt[i] = 8;
var i;
for (i = 144; i < 256; ++i)
  flt[i] = 9;
var i;
for (i = 256; i < 280; ++i)
  flt[i] = 7;
var i;
for (i = 280; i < 288; ++i)
  flt[i] = 8;
var i;
var fdt = new u8(32);
for (i = 0; i < 32; ++i)
  fdt[i] = 5;
var i;
var flm = /* @__PURE__ */ hMap(flt, 9, 0);
var flrm = /* @__PURE__ */ hMap(flt, 9, 1);
var fdm = /* @__PURE__ */ hMap(fdt, 5, 0);
var fdrm = /* @__PURE__ */ hMap(fdt, 5, 1);
var max = function(a) {
  var m = a[0];
  for (var i2 = 1; i2 < a.length; ++i2) {
    if (a[i2] > m)
      m = a[i2];
  }
  return m;
};
var bits = function(d, p, m) {
  var o = p / 8 | 0;
  return (d[o] | d[o + 1] << 8) >> (p & 7) & m;
};
var bits16 = function(d, p) {
  var o = p / 8 | 0;
  return (d[o] | d[o + 1] << 8 | d[o + 2] << 16) >> (p & 7);
};
var shft = function(p) {
  return (p + 7) / 8 | 0;
};
var slc = function(v, s, e) {
  if (s == null || s < 0)
    s = 0;
  if (e == null || e > v.length)
    e = v.length;
  return new u8(v.subarray(s, e));
};
var ec = [
  "unexpected EOF",
  "invalid block type",
  "invalid length/literal",
  "invalid distance",
  "stream finished",
  "no stream handler",
  ,
  // determined by compression function
  "no callback",
  "invalid UTF-8 data",
  "invalid extra field",
  "date not in range 1980-2099",
  "filename too long",
  "stream finishing",
  "invalid zip data",
  // determined by unknown compression method
  "comment too long"
];
var err = function(ind, msg, nt) {
  var e = new Error(msg || ec[ind]);
  e.code = ind;
  if (Error.captureStackTrace)
    Error.captureStackTrace(e, err);
  if (!nt)
    throw e;
  return e;
};
var inflt = function(dat, st, buf, dict) {
  var sl = dat.length, dl = dict ? dict.length : 0, tbts = sl * 8;
  var noBuf = !buf, fst = st.i;
  var resize = noBuf || fst != 2;
  var final = st.f || 0, pos = st.p || 0, bt = st.b || 0, lm = st.l, dm = st.d, lbt = st.m, dbt = st.n;
  if (!sl || final && !lm)
    return noBuf ? new u8(0) : buf.subarray(0, st.b || 0);
  if (noBuf)
    buf = new u8(sl * 3);
  var cbuf = function(l2) {
    var bl = buf.length;
    if (l2 > bl) {
      var nbuf = new u8(Math.max(bl * 2, l2));
      nbuf.set(buf);
      buf = nbuf;
    }
  };
  do {
    if (!lm) {
      final = bits(dat, pos, 1);
      var type = bits(dat, pos + 1, 3);
      pos += 3;
      if (!type) {
        var s = shft(pos) + 4, l = dat[s - 4] | dat[s - 3] << 8, t = s + l;
        if (t > sl) {
          if (fst)
            err(0);
          break;
        }
        if (resize)
          cbuf(bt + l);
        buf.set(dat.subarray(s, Math.min(t, s + buf.length - bt)), bt);
        st.b = bt += l, st.p = pos = t * 8, st.f = final;
        continue;
      } else if (type == 1)
        lm = flrm, dm = fdrm, lbt = 9, dbt = 5;
      else if (type == 2) {
        var hLit = bits(dat, pos, 31) + 257, hcLen = bits(dat, pos + 10, 15) + 4;
        var tl = hLit + bits(dat, pos + 5, 31) + 1;
        pos += 14;
        var ldt = new u8(tl);
        var clt = new u8(19);
        for (var i2 = 0; i2 < hcLen; ++i2) {
          clt[clim[i2]] = bits(dat, pos + i2 * 3, 7);
        }
        pos += hcLen * 3;
        var clb = max(clt), clbmsk = (1 << clb) - 1;
        var clm = hMap(clt, clb, 1);
        for (var i2 = 0; i2 < tl; ) {
          var r = clm[bits(dat, pos, clbmsk)];
          pos += r & 15;
          var s = r >> 4;
          if (s < 16) {
            ldt[i2++] = s;
          } else {
            var c = 0, n = 0;
            if (s == 16)
              n = 3 + bits(dat, pos, 3), pos += 2, c = ldt[i2 - 1];
            else if (s == 17)
              n = 3 + bits(dat, pos, 7), pos += 3;
            else if (s == 18)
              n = 11 + bits(dat, pos, 127), pos += 7;
            while (n--)
              ldt[i2++] = c;
          }
        }
        var lt = ldt.subarray(0, hLit), dt = ldt.subarray(hLit);
        lbt = max(lt);
        dbt = max(dt);
        lm = hMap(lt, lbt, 1);
        dm = hMap(dt, dbt, 1);
      } else
        err(1);
      if (pos > tbts) {
        if (fst)
          err(0);
        break;
      }
    }
    if (resize)
      cbuf(bt + 131072);
    var lms = (1 << lbt) - 1, dms = (1 << dbt) - 1;
    var lpos = pos;
    for (; ; lpos = pos) {
      var c = lm[bits16(dat, pos) & lms], sym = c >> 4;
      pos += c & 15;
      if (pos > tbts) {
        if (fst)
          err(0);
        break;
      }
      if (!c)
        err(2);
      if (sym < 256)
        buf[bt++] = sym;
      else if (sym == 256) {
        lpos = pos, lm = null;
        break;
      } else {
        var add = sym - 254;
        if (sym > 264) {
          var i2 = sym - 257, b = fleb[i2];
          add = bits(dat, pos, (1 << b) - 1) + fl[i2];
          pos += b;
        }
        var d = dm[bits16(dat, pos) & dms], dsym = d >> 4;
        if (!d)
          err(3);
        pos += d & 15;
        var dt = fd[dsym];
        if (dsym > 3) {
          var b = fdeb[dsym];
          dt += bits16(dat, pos) & (1 << b) - 1, pos += b;
        }
        if (pos > tbts) {
          if (fst)
            err(0);
          break;
        }
        if (resize)
          cbuf(bt + 131072);
        var end = bt + add;
        if (bt < dt) {
          var shift = dl - dt, dend = Math.min(dt, end);
          if (shift + bt < 0)
            err(3);
          for (; bt < dend; ++bt)
            buf[bt] = dict[shift + bt];
        }
        for (; bt < end; ++bt)
          buf[bt] = buf[bt - dt];
      }
    }
    st.l = lm, st.p = lpos, st.b = bt, st.f = final;
    if (lm)
      final = 1, st.m = lbt, st.d = dm, st.n = dbt;
  } while (!final && (resize || bt < buf.length));
  return bt != buf.length && noBuf ? slc(buf, 0, bt) : buf.subarray(0, bt);
};
var wbits = function(d, p, v) {
  v <<= p & 7;
  var o = p / 8 | 0;
  d[o] |= v;
  d[o + 1] |= v >> 8;
};
var wbits16 = function(d, p, v) {
  v <<= p & 7;
  var o = p / 8 | 0;
  d[o] |= v;
  d[o + 1] |= v >> 8;
  d[o + 2] |= v >> 16;
};
var hTree = function(d, mb) {
  var t = [];
  for (var i2 = 0; i2 < d.length; ++i2) {
    if (d[i2])
      t.push({ s: i2, f: d[i2] });
  }
  var s = t.length;
  var t2 = t.slice();
  if (s <= 1) {
    var c = s && t[0].s;
    var v = new u8(c + 1);
    v[c] = 1;
    return { t: v, l: 1 };
  }
  t.sort(function(a, b) {
    return a.f - b.f;
  });
  t.push({ s: -1, f: 25001 });
  var l = t[0], r = t[1], i0 = 0, i1 = 1, i22 = 2;
  t[0] = { s: -1, f: l.f + r.f, l, r };
  while (i1 != s - 1) {
    l = t[t[i0].f < t[i22].f ? i0++ : i22++];
    r = t[i0 != i1 && t[i0].f < t[i22].f ? i0++ : i22++];
    t[i1++] = { s: -1, f: l.f + r.f, l, r };
  }
  var maxSym = t2[0].s;
  for (var i2 = 1; i2 < s; ++i2) {
    if (t2[i2].s > maxSym)
      maxSym = t2[i2].s;
  }
  var tr = new u16(maxSym + 1);
  var mbt = ln(t[i1 - 1], tr, 0);
  if (mbt > mb) {
    var i2 = 0, dt = 0;
    var lft = mbt - mb, cst = 1 << lft;
    t2.sort(function(a, b) {
      return tr[b.s] - tr[a.s] || a.f - b.f;
    });
    for (; i2 < s; ++i2) {
      var i2_1 = t2[i2].s;
      if (tr[i2_1] > mb) {
        dt += cst - (1 << mbt - tr[i2_1]);
        tr[i2_1] = mb;
      } else
        break;
    }
    dt >>= lft;
    while (dt > 0) {
      var i2_2 = t2[i2].s;
      if (tr[i2_2] < mb)
        dt -= 1 << mb - tr[i2_2]++ - 1;
      else
        ++i2;
    }
    for (; i2 >= 0 && dt; --i2) {
      var i2_3 = t2[i2].s;
      if (tr[i2_3] == mb) {
        --tr[i2_3];
        ++dt;
      }
    }
    mbt = mb;
  }
  return { t: new u8(tr), l: mbt };
};
var ln = function(n, l, d) {
  return n.s == -1 ? Math.max(ln(n.l, l, d + 1), ln(n.r, l, d + 1)) : l[n.s] = d;
};
var lc = function(c) {
  var s = c.length;
  while (s && !c[--s])
    ;
  var cl = new u16(++s);
  var cli = 0, cln = c[0], cls = 1;
  var w = function(v) {
    cl[cli++] = v;
  };
  for (var i2 = 1; i2 <= s; ++i2) {
    if (c[i2] == cln && i2 != s)
      ++cls;
    else {
      if (!cln && cls > 2) {
        for (; cls > 138; cls -= 138)
          w(32754);
        if (cls > 2) {
          w(cls > 10 ? cls - 11 << 5 | 28690 : cls - 3 << 5 | 12305);
          cls = 0;
        }
      } else if (cls > 3) {
        w(cln), --cls;
        for (; cls > 6; cls -= 6)
          w(8304);
        if (cls > 2)
          w(cls - 3 << 5 | 8208), cls = 0;
      }
      while (cls--)
        w(cln);
      cls = 1;
      cln = c[i2];
    }
  }
  return { c: cl.subarray(0, cli), n: s };
};
var clen = function(cf, cl) {
  var l = 0;
  for (var i2 = 0; i2 < cl.length; ++i2)
    l += cf[i2] * cl[i2];
  return l;
};
var wfblk = function(out, pos, dat) {
  var s = dat.length;
  var o = shft(pos + 2);
  out[o] = s;
  out[o + 1] = s >> 8;
  out[o + 2] = out[o] ^ 255;
  out[o + 3] = out[o + 1] ^ 255;
  for (var i2 = 0; i2 < s; ++i2)
    out[o + i2 + 4] = dat[i2];
  return (o + 4 + s) * 8;
};
var wblk = function(dat, out, final, syms, lf, df, eb, li, bs, bl, p) {
  wbits(out, p++, final);
  ++lf[256];
  var _a2 = hTree(lf, 15), dlt = _a2.t, mlb = _a2.l;
  var _b2 = hTree(df, 15), ddt = _b2.t, mdb = _b2.l;
  var _c = lc(dlt), lclt = _c.c, nlc = _c.n;
  var _d = lc(ddt), lcdt = _d.c, ndc = _d.n;
  var lcfreq = new u16(19);
  for (var i2 = 0; i2 < lclt.length; ++i2)
    ++lcfreq[lclt[i2] & 31];
  for (var i2 = 0; i2 < lcdt.length; ++i2)
    ++lcfreq[lcdt[i2] & 31];
  var _e = hTree(lcfreq, 7), lct = _e.t, mlcb = _e.l;
  var nlcc = 19;
  for (; nlcc > 4 && !lct[clim[nlcc - 1]]; --nlcc)
    ;
  var flen = bl + 5 << 3;
  var ftlen = clen(lf, flt) + clen(df, fdt) + eb;
  var dtlen = clen(lf, dlt) + clen(df, ddt) + eb + 14 + 3 * nlcc + clen(lcfreq, lct) + 2 * lcfreq[16] + 3 * lcfreq[17] + 7 * lcfreq[18];
  if (bs >= 0 && flen <= ftlen && flen <= dtlen)
    return wfblk(out, p, dat.subarray(bs, bs + bl));
  var lm, ll, dm, dl;
  wbits(out, p, 1 + (dtlen < ftlen)), p += 2;
  if (dtlen < ftlen) {
    lm = hMap(dlt, mlb, 0), ll = dlt, dm = hMap(ddt, mdb, 0), dl = ddt;
    var llm = hMap(lct, mlcb, 0);
    wbits(out, p, nlc - 257);
    wbits(out, p + 5, ndc - 1);
    wbits(out, p + 10, nlcc - 4);
    p += 14;
    for (var i2 = 0; i2 < nlcc; ++i2)
      wbits(out, p + 3 * i2, lct[clim[i2]]);
    p += 3 * nlcc;
    var lcts = [lclt, lcdt];
    for (var it = 0; it < 2; ++it) {
      var clct = lcts[it];
      for (var i2 = 0; i2 < clct.length; ++i2) {
        var len = clct[i2] & 31;
        wbits(out, p, llm[len]), p += lct[len];
        if (len > 15)
          wbits(out, p, clct[i2] >> 5 & 127), p += clct[i2] >> 12;
      }
    }
  } else {
    lm = flm, ll = flt, dm = fdm, dl = fdt;
  }
  for (var i2 = 0; i2 < li; ++i2) {
    var sym = syms[i2];
    if (sym > 255) {
      var len = sym >> 18 & 31;
      wbits16(out, p, lm[len + 257]), p += ll[len + 257];
      if (len > 7)
        wbits(out, p, sym >> 23 & 31), p += fleb[len];
      var dst = sym & 31;
      wbits16(out, p, dm[dst]), p += dl[dst];
      if (dst > 3)
        wbits16(out, p, sym >> 5 & 8191), p += fdeb[dst];
    } else {
      wbits16(out, p, lm[sym]), p += ll[sym];
    }
  }
  wbits16(out, p, lm[256]);
  return p + ll[256];
};
var deo = /* @__PURE__ */ new i32([65540, 131080, 131088, 131104, 262176, 1048704, 1048832, 2114560, 2117632]);
var et = /* @__PURE__ */ new u8(0);
var dflt = function(dat, lvl, plvl, pre, post, st) {
  var s = st.z == null ? dat.length : st.z;
  var o = new u8(pre + s + 5 * (1 + Math.ceil(s / 7e3)) + post);
  var w = o.subarray(pre, o.length - post);
  var lst = st.l;
  var pos = (st.r || 0) & 7, wi = st.w || 0;
  if (lvl) {
    if (pos)
      w[0] = st.r >> 3;
    var opt = deo[lvl - 1];
    var n = opt >> 13, c = opt & 8191;
    var msk_1 = (1 << plvl) - 1;
    var prev = st.p || new u16(32768), head = st.h || new u16(msk_1 + 1);
    var bs1_1 = Math.ceil(plvl / 3), bs2_1 = 2 * bs1_1;
    var hsh = function(i3) {
      return (dat[i3] ^ dat[i3 + 1] << bs1_1 ^ dat[i3 + 2] << bs2_1) & msk_1;
    };
    var syms = new i32(25e3);
    var lf = new u16(288), df = new u16(32);
    var lc_1 = 0, eb = 0, i2 = st.i || 0, li = 0, bs = wi;
    for (; i2 + 2 < s; ++i2) {
      var hv = hsh(i2);
      var imod = i2 & 32767, pimod = head[hv];
      prev[imod] = pimod;
      head[hv] = imod;
      if (wi <= i2) {
        var rem = s - i2;
        if ((lc_1 > 7e3 || li > 24576) && (rem > 423 || !lst)) {
          pos = wblk(dat, w, 0, syms, lf, df, eb, li, bs, i2 - bs, pos);
          li = lc_1 = eb = 0, bs = i2;
          for (var j = 0; j < 286; ++j)
            lf[j] = 0;
          for (var j = 0; j < 30; ++j)
            df[j] = 0;
        }
        var l = 2, d = 0, ch_1 = c, dif = imod - pimod & 32767;
        if (rem > 2 && hv == hsh(i2 - dif)) {
          var maxn = Math.min(n, rem) - 1;
          var maxd = Math.min(32767, i2);
          var ml = Math.min(258, rem);
          while (dif <= maxd && --ch_1 && imod != pimod) {
            if (dat[i2 + l] == dat[i2 + l - dif]) {
              var nl = 0;
              for (; nl < ml && dat[i2 + nl] == dat[i2 + nl - dif]; ++nl)
                ;
              if (nl > l) {
                l = nl, d = dif;
                if (nl > maxn)
                  break;
                var mmd = Math.min(dif, nl - 2);
                var md = 0;
                for (var j = 0; j < mmd; ++j) {
                  var ti = i2 - dif + j & 32767;
                  var pti = prev[ti];
                  var cd = ti - pti & 32767;
                  if (cd > md)
                    md = cd, pimod = ti;
                }
              }
            }
            imod = pimod, pimod = prev[imod];
            dif += imod - pimod & 32767;
          }
        }
        if (d) {
          syms[li++] = 268435456 | revfl[l] << 18 | revfd[d];
          var lin = revfl[l] & 31, din = revfd[d] & 31;
          eb += fleb[lin] + fdeb[din];
          ++lf[257 + lin];
          ++df[din];
          wi = i2 + l;
          ++lc_1;
        } else {
          syms[li++] = dat[i2];
          ++lf[dat[i2]];
        }
      }
    }
    for (i2 = Math.max(i2, wi); i2 < s; ++i2) {
      syms[li++] = dat[i2];
      ++lf[dat[i2]];
    }
    pos = wblk(dat, w, lst, syms, lf, df, eb, li, bs, i2 - bs, pos);
    if (!lst) {
      st.r = pos & 7 | w[pos / 8 | 0] << 3;
      pos -= 7;
      st.h = head, st.p = prev, st.i = i2;
    }
  } else {
    var z = Math.max(s, wi + lst);
    for (var i2 = wi; i2 < z; i2 += 65535) {
      var e = i2 + 65535;
      if (e >= s) {
        w[pos / 8 | 0] = lst;
        e = s;
      }
      pos = wfblk(w, pos + 1, dat.subarray(i2, e));
    }
    st.i = s;
  }
  return slc(o, 0, pre + shft(pos) + post);
};
var crct = /* @__PURE__ */ (function() {
  var t = new Int32Array(256);
  for (var i2 = 0; i2 < 256; ++i2) {
    var c = i2, k = 9;
    while (--k)
      c = (c & 1 && -306674912) ^ c >>> 1;
    t[i2] = c;
  }
  return t;
})();
var crc = function() {
  var c = -1;
  return {
    p: function(d) {
      var cr = c;
      for (var i2 = 0; i2 < d.length; ++i2)
        cr = crct[cr & 255 ^ d[i2]] ^ cr >>> 8;
      c = cr;
    },
    d: function() {
      return ~c;
    }
  };
};
var dopt = function(dat, opt, pre, post, st) {
  if (!st) {
    st = { l: 1 };
    if (opt.dictionary) {
      var dict = opt.dictionary.subarray(-32768);
      var newDat = new u8(dict.length + dat.length);
      newDat.set(dict);
      newDat.set(dat, dict.length);
      dat = newDat;
      st.w = dict.length;
    }
  }
  return dflt(dat, opt.level == null ? 6 : opt.level, opt.mem == null ? st.l ? Math.ceil(Math.max(8, Math.min(13, Math.log(dat.length))) * 1.5) : 20 : 12 + opt.mem, pre, post, st);
};
var wbytes = function(d, b, v) {
  for (; v; ++b)
    d[b] = v, v >>>= 8;
};
var gzh = function(c, o) {
  var fn = o.filename;
  c[0] = 31, c[1] = 139, c[2] = 8, c[8] = o.level < 2 ? 4 : o.level == 9 ? 2 : 0, c[9] = 3;
  if (o.mtime != 0)
    wbytes(c, 4, Math.floor(new Date(o.mtime || Date.now()) / 1e3));
  if (fn) {
    c[3] = 8;
    for (var i2 = 0; i2 <= fn.length; ++i2)
      c[i2 + 10] = fn.charCodeAt(i2);
  }
};
var gzs = function(d) {
  if (d[0] != 31 || d[1] != 139 || d[2] != 8)
    err(6, "invalid gzip data");
  var flg = d[3];
  var st = 10;
  if (flg & 4)
    st += (d[10] | d[11] << 8) + 2;
  for (var zs = (flg >> 3 & 1) + (flg >> 4 & 1); zs > 0; zs -= !d[st++])
    ;
  return st + (flg & 2);
};
var gzl = function(d) {
  var l = d.length;
  return (d[l - 4] | d[l - 3] << 8 | d[l - 2] << 16 | d[l - 1] << 24) >>> 0;
};
var gzhl = function(o) {
  return 10 + (o.filename ? o.filename.length + 1 : 0);
};
function gzipSync(data, opts) {
  if (!opts)
    opts = {};
  var c = crc(), l = data.length;
  c.p(data);
  var d = dopt(data, opts, gzhl(opts), 8), s = d.length;
  return gzh(d, opts), wbytes(d, s - 8, c.d()), wbytes(d, s - 4, l), d;
}
function gunzipSync(data, opts) {
  var st = gzs(data), sc = data.length - st - 8, su = gzl(data);
  if (sc < 0 || su > sc * 1032)
    err(6, "invalid gzip data");
  return inflt(data.subarray(st, -8), { i: 2 }, opts && opts.out || new u8(su), opts && opts.dictionary);
}
var td = typeof TextDecoder != "undefined" && /* @__PURE__ */ new TextDecoder();
var tds = 0;
try {
  td.decode(et, { stream: true });
  tds = 1;
} catch (e) {
}

// node_modules/kdbxweb/lib/format/kdbx-uuid.ts
var UuidLength = 16;
var EmptyUuidStr = "AAAAAAAAAAAAAAAAAAAAAA==";
var KdbxUuid = class _KdbxUuid {
  id;
  empty;
  constructor(ab) {
    if (ab === void 0) {
      ab = new ArrayBuffer(UuidLength);
    } else if (typeof ab === "string") {
      ab = base64ToBytes(ab);
    }
    if (ab.byteLength !== UuidLength) {
      throw new KdbxError(ErrorCodes.FileCorrupt, `bad UUID length: ${ab.byteLength}`);
    }
    this.id = bytesToBase64(ab);
    this.empty = this.id === EmptyUuidStr;
  }
  equals(other) {
    return other && other.toString() === this.toString() || false;
  }
  get bytes() {
    return this.toBytes();
  }
  static random() {
    return new _KdbxUuid(random(UuidLength));
  }
  toString() {
    return this.id;
  }
  valueOf() {
    return this.id;
  }
  toBytes() {
    return base64ToBytes(this.id);
  }
};

// node_modules/kdbxweb/lib/format/kdbx-binaries.ts
var KdbxBinaries = class _KdbxBinaries {
  // temporary map used during database loading
  _mapById = /* @__PURE__ */ new Map();
  // in runtime, entries are addressed by hash
  _mapByHash = /* @__PURE__ */ new Map();
  // kept to be able to find binaries by id as well
  _idToHash = /* @__PURE__ */ new Map();
  computeHashes() {
    const promises = [...this._mapById].map(
      ([id, binary]) => _KdbxBinaries.getBinaryHash(binary).then((hash) => {
        this._idToHash.set(id, hash);
        this._mapByHash.set(hash, binary);
      })
    );
    return Promise.all(promises).then(() => {
      this._mapById.clear();
    });
  }
  static getBinaryHash(binary) {
    let promise;
    if (binary instanceof ProtectedValue) {
      promise = binary.getHash();
    } else {
      binary = arrayToBuffer(binary);
      promise = sha256(binary);
    }
    return promise.then(bytesToHex);
  }
  add(value) {
    if (value instanceof Uint8Array) {
      value = arrayToBuffer(value);
    }
    return _KdbxBinaries.getBinaryHash(value).then((hash) => {
      this._mapByHash.set(hash, value);
      return { hash, value };
    });
  }
  addWithNextId(value) {
    const id = this._mapById.size.toString();
    this.addWithId(id, value);
  }
  addWithId(id, value) {
    if (value instanceof Uint8Array) {
      value = arrayToBuffer(value);
    }
    this._mapById.set(id, value);
  }
  addWithHash(binary) {
    this._mapByHash.set(binary.hash, binary.value);
  }
  deleteWithHash(hash) {
    this._mapByHash.delete(hash);
  }
  getByRef(binaryRef) {
    const hash = this._idToHash.get(binaryRef.ref);
    if (!hash) {
      return void 0;
    }
    const value = this._mapByHash.get(hash);
    if (!value) {
      return void 0;
    }
    return { hash, value };
  }
  getRefByHash(hash) {
    const ref = [...this._mapByHash.keys()].indexOf(hash);
    if (ref < 0) {
      return void 0;
    }
    return { ref: ref.toString() };
  }
  getAll() {
    return [...this._mapByHash.values()].map((value, index) => {
      return { ref: index.toString(), value };
    });
  }
  getAllWithHashes() {
    return [...this._mapByHash].map(([hash, value]) => ({
      hash,
      value
    }));
  }
  getValueByHash(hash) {
    return this._mapByHash.get(hash);
  }
  static isKdbxBinaryRef(binary) {
    return !!binary?.ref;
  }
  static isKdbxBinaryWithHash(binary) {
    return !!binary?.hash;
  }
};

// node_modules/kdbxweb/lib/utils/xml-utils.ts
var DateRegex = /\.\d\d\d/;
var EpochSeconds = 62135596800;
var TagsSplitRegex = /\s*[;,:]\s*/;
function createDOMParser() {
  const parserArg = {
    errorHandler: {
      warning: () => {},
      error: (e) => {
        throw e;
      },
      fatalError: (e) => {
        throw e;
      }
    }
  };
  const { DOMParser: DOMParser3 } = (init_xmldom_compat(), __toCommonJS(xmldom_compat_exports));
  return new DOMParser3(parserArg);
}
function createXMLSerializer() {
  const { XMLSerializer } = (init_xmldom_compat(), __toCommonJS(xmldom_compat_exports));
  return new XMLSerializer();
}
function parse(xml) {
  const parser = createDOMParser();
  let doc;
  xml = xml.replace(/[\x00-\x09\x0B-\x0C\x0E-\x1F]/g, "");
  try {
    doc = parser.parseFromString(xml, "application/xml");
  } catch (e) {
    const errMsg = e instanceof Error ? e.message : String(e);
    throw new KdbxError(ErrorCodes.FileCorrupt, `bad xml: ${errMsg}`);
  }
  if (!doc.documentElement) {
    throw new KdbxError(ErrorCodes.FileCorrupt, "bad xml");
  }
  const parserError = doc.getElementsByTagName("parsererror")[0];
  if (parserError) {
    throw new KdbxError(ErrorCodes.FileCorrupt, `bad xml: ${parserError.textContent}`);
  }
  return doc;
}
function serialize(doc, prettyPrint = false) {
  if (prettyPrint) {
    prettyPrintXmlNode(doc, 0);
  }
  let xml = createXMLSerializer().serializeToString(doc);
  if (prettyPrint && xml.startsWith("<?")) {
    xml = xml.replace(/^(<\?.*?\?>)</, "$1\n<");
  }
  return xml;
}
function prettyPrintXmlNode(node, indentationLevel) {
  const numChildNodes = node.childNodes.length;
  if (numChildNodes === 0) {
    return;
  }
  const formatStr = "\n" + "    ".repeat(indentationLevel);
  const prevFormatStr = indentationLevel > 0 ? "\n" + "    ".repeat(indentationLevel - 1) : "";
  const doc = node.ownerDocument || node;
  const childNodes = [];
  let childNode;
  for (let i2 = 0; i2 < numChildNodes; i2++) {
    childNode = node.childNodes[i2];
    if (childNode.nodeType !== doc.TEXT_NODE && childNode.nodeType !== doc.PROCESSING_INSTRUCTION_NODE) {
      childNodes.push(childNode);
    }
  }
  for (let j = 0; j < childNodes.length; j++) {
    childNode = childNodes[j];
    const isFirstDocumentNode = indentationLevel === 0 && j === 0;
    if (!isFirstDocumentNode) {
      const textNodeBefore = doc.createTextNode(formatStr);
      node.insertBefore(textNodeBefore, childNode);
    }
    if (!childNode.nextSibling && indentationLevel > 0) {
      const textNodeAfter = doc.createTextNode(prevFormatStr);
      node.appendChild(textNodeAfter);
    }
    prettyPrintXmlNode(childNode, indentationLevel + 1);
  }
}
function create(rootNode) {
  return parse('<?xml version="1.0" encoding="utf-8" standalone="yes"?><' + rootNode + "/>");
}
function getChildNode(node, tagName, errorMsgIfAbsent) {
  if (node && node.childNodes) {
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      if (cn[i2].tagName === tagName) {
        return cn[i2];
      }
    }
  }
  if (errorMsgIfAbsent) {
    throw new KdbxError(ErrorCodes.FileCorrupt, errorMsgIfAbsent);
  } else {
    return null;
  }
}
function addChildNode(node, tagName) {
  return node.appendChild((node.ownerDocument || node).createElement(tagName));
}
function getText(node) {
  if (!node?.childNodes) {
    return void 0;
  }
  return node.protectedValue ? node.protectedValue.getText() : node.textContent ?? void 0;
}
function setText(node, text) {
  node.textContent = text || "";
}
function getTags(node) {
  const text = getText(node);
  if (!text) {
    return [];
  }
  return text.split(TagsSplitRegex).map((t) => t.trim()).filter((s) => s);
}
function setTags(node, tags) {
  setText(node, tags.join(", "));
}
function getBytes(node) {
  const text = getText(node);
  return text ? arrayToBuffer(base64ToBytes(text)) : void 0;
}
function setBytes(node, bytes) {
  if (typeof bytes === "string") {
    bytes = base64ToBytes(bytes);
  }
  setText(node, bytes ? bytesToBase64(arrayToBuffer(bytes)) : void 0);
}
function getDate(node) {
  const text = getText(node);
  if (!text) {
    return void 0;
  }
  if (text.indexOf(":") > 0) {
    return new Date(text);
  }
  const bytes = new DataView(arrayToBuffer(base64ToBytes(text)));
  const secondsFrom00 = new Int64(bytes.getUint32(0, true), bytes.getUint32(4, true)).value;
  const diff = (secondsFrom00 - EpochSeconds) * 1e3;
  return new Date(diff);
}
function setDate(node, date, binary = false) {
  if (date) {
    if (binary) {
      const secondsFrom00 = Math.floor(date.getTime() / 1e3) + EpochSeconds;
      const bytes = new DataView(new ArrayBuffer(8));
      const val64 = Int64.from(secondsFrom00);
      bytes.setUint32(0, val64.lo, true);
      bytes.setUint32(4, val64.hi, true);
      setText(node, bytesToBase64(bytes.buffer));
    } else {
      setText(node, date.toISOString().replace(DateRegex, ""));
    }
  } else {
    setText(node, "");
  }
}
function getNumber(node) {
  const text = getText(node);
  return text ? +text : void 0;
}
function setNumber(node, number) {
  setText(node, typeof number === "number" && !isNaN(number) ? number.toString() : void 0);
}
function getBoolean(node) {
  const text = getText(node);
  return text ? strToBoolean(text) : void 0;
}
function setBoolean(node, boolean) {
  setText(
    node,
    boolean === void 0 ? "" : boolean === null ? "null" : boolean ? "True" : "False"
  );
}
function strToBoolean(str) {
  switch (str?.toLowerCase()) {
    case "true":
      return true;
    case "false":
      return false;
    case "null":
      return null;
  }
  return void 0;
}
function getUuid(node) {
  const bytes = getBytes(node);
  return bytes ? new KdbxUuid(bytes) : void 0;
}
function setUuid(node, uuid) {
  const uuidBytes = uuid instanceof KdbxUuid ? uuid.toBytes() : uuid;
  setBytes(node, uuidBytes);
}
function getProtectedText(node) {
  return (node.protectedValue || node.textContent) ?? void 0;
}
function setProtectedText(node, text) {
  if (text instanceof ProtectedValue) {
    node.protectedValue = text;
    node.setAttribute(Attr.Protected, "True");
  } else {
    setText(node, text);
  }
}
function getProtectedBinary(node) {
  if (node.protectedValue) {
    return node.protectedValue;
  }
  const text = node.textContent;
  const ref = node.getAttribute(Attr.Ref);
  if (ref) {
    return { ref };
  }
  if (!text) {
    return void 0;
  }
  const compressed = strToBoolean(node.getAttribute(Attr.Compressed));
  let bytes = base64ToBytes(text);
  if (compressed) {
    bytes = gunzipSync(bytes);
  }
  return arrayToBuffer(bytes);
}
function setProtectedBinary(node, binary) {
  if (binary instanceof ProtectedValue) {
    node.protectedValue = binary;
    node.setAttribute(Attr.Protected, "True");
  } else if (KdbxBinaries.isKdbxBinaryRef(binary)) {
    node.setAttribute(Attr.Ref, binary.ref);
  } else {
    setBytes(node, binary);
  }
}
function traverse(node, callback) {
  callback(node);
  for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
    const childNode = cn[i2];
    if (childNode.tagName) {
      traverse(childNode, callback);
    }
  }
}
function setProtectedValues(node, protectSaltGenerator) {
  traverse(node, (node2) => {
    if (strToBoolean(node2.getAttribute(Attr.Protected))) {
      try {
        const value = arrayToBuffer(base64ToBytes(node2.textContent || ""));
        if (value.byteLength) {
          const salt = protectSaltGenerator.getSalt(value.byteLength);
          node2.protectedValue = new ProtectedValue(value, salt);
        }
      } catch (e) {
        throw new KdbxError(
          ErrorCodes.FileCorrupt,
          `bad protected value at line ${node2.lineNumber}: ${e}`
        );
      }
    }
  });
}
function updateProtectedValuesSalt(node, protectSaltGenerator) {
  traverse(node, (node2) => {
    if (strToBoolean(node2.getAttribute(Attr.Protected)) && node2.protectedValue) {
      const newSalt = protectSaltGenerator.getSalt(node2.protectedValue.byteLength);
      node2.protectedValue.setSalt(newSalt);
      node2.textContent = node2.protectedValue.toString();
    }
  });
}
function unprotectValues(node) {
  traverse(node, (node2) => {
    if (strToBoolean(node2.getAttribute(Attr.Protected)) && node2.protectedValue) {
      node2.removeAttribute(Attr.Protected);
      node2.setAttribute(Attr.ProtectedInMemPlainXml, "True");
      node2.textContent = node2.protectedValue.getText();
    }
  });
}
function protectUnprotectedValues(node) {
  traverse(node, (node2) => {
    if (strToBoolean(node2.getAttribute(Attr.ProtectedInMemPlainXml)) && node2.protectedValue) {
      node2.removeAttribute(Attr.ProtectedInMemPlainXml);
      node2.setAttribute(Attr.Protected, "True");
      node2.textContent = node2.protectedValue.toString();
    }
  });
}
function protectPlainValues(node) {
  traverse(node, (node2) => {
    if (strToBoolean(node2.getAttribute(Attr.ProtectedInMemPlainXml))) {
      node2.protectedValue = ProtectedValue.fromString(node2.textContent || "");
      node2.textContent = node2.protectedValue.toString();
      node2.removeAttribute(Attr.ProtectedInMemPlainXml);
      node2.setAttribute(Attr.Protected, "True");
    }
  });
}

// node_modules/kdbxweb/lib/format/kdbx-deleted-object.ts
var KdbxDeletedObject = class _KdbxDeletedObject {
  uuid;
  deletionTime;
  readNode(node) {
    switch (node.tagName) {
      case Elem.Uuid:
        this.uuid = getUuid(node);
        break;
      case Elem.DeletionTime:
        this.deletionTime = getDate(node);
        break;
    }
  }
  write(parentNode, ctx) {
    const node = addChildNode(parentNode, Elem.DeletedObject);
    setUuid(addChildNode(node, Elem.Uuid), this.uuid);
    ctx.setXmlDate(addChildNode(node, Elem.DeletionTime), this.deletionTime);
  }
  static read(xmlNode) {
    const obj = new _KdbxDeletedObject();
    for (let i2 = 0, cn = xmlNode.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      if (childNode.tagName) {
        obj.readNode(childNode);
      }
    }
    return obj;
  }
};

// node_modules/kdbxweb/lib/format/kdbx-times.ts
var KdbxTimes = class _KdbxTimes {
  creationTime;
  lastModTime;
  lastAccessTime;
  expiryTime;
  expires;
  usageCount;
  locationChanged;
  readNode(node) {
    switch (node.tagName) {
      case Elem.CreationTime:
        this.creationTime = getDate(node);
        break;
      case Elem.LastModTime:
        this.lastModTime = getDate(node);
        break;
      case Elem.LastAccessTime:
        this.lastAccessTime = getDate(node);
        break;
      case Elem.ExpiryTime:
        this.expiryTime = getDate(node);
        break;
      case Elem.Expires:
        this.expires = getBoolean(node);
        break;
      case Elem.UsageCount:
        this.usageCount = getNumber(node);
        break;
      case Elem.LocationChanged:
        this.locationChanged = getDate(node);
        break;
    }
  }
  clone() {
    const clone = new _KdbxTimes();
    clone.creationTime = this.creationTime;
    clone.lastModTime = this.lastModTime;
    clone.lastAccessTime = this.lastAccessTime;
    clone.expiryTime = this.expiryTime;
    clone.expires = this.expires;
    clone.usageCount = this.usageCount;
    clone.locationChanged = this.locationChanged;
    return clone;
  }
  update() {
    const now = /* @__PURE__ */ new Date();
    this.lastModTime = now;
    this.lastAccessTime = now;
  }
  write(parentNode, ctx) {
    const node = addChildNode(parentNode, Elem.Times);
    ctx.setXmlDate(addChildNode(node, Elem.CreationTime), this.creationTime);
    ctx.setXmlDate(addChildNode(node, Elem.LastModTime), this.lastModTime);
    ctx.setXmlDate(
      addChildNode(node, Elem.LastAccessTime),
      this.lastAccessTime
    );
    ctx.setXmlDate(addChildNode(node, Elem.ExpiryTime), this.expiryTime);
    setBoolean(addChildNode(node, Elem.Expires), this.expires);
    setNumber(addChildNode(node, Elem.UsageCount), this.usageCount);
    ctx.setXmlDate(
      addChildNode(node, Elem.LocationChanged),
      this.locationChanged
    );
  }
  static create() {
    const times = new _KdbxTimes();
    const now = /* @__PURE__ */ new Date();
    times.creationTime = now;
    times.lastModTime = now;
    times.lastAccessTime = now;
    times.expiryTime = now;
    times.expires = false;
    times.usageCount = 0;
    times.locationChanged = now;
    return times;
  }
  static read(xmlNode) {
    const obj = new _KdbxTimes();
    for (let i2 = 0, cn = xmlNode.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      if (childNode.tagName) {
        obj.readNode(childNode);
      }
    }
    return obj;
  }
};

// node_modules/kdbxweb/lib/format/kdbx-custom-data.ts
var KdbxCustomData = class {
  static read(node) {
    const customData = /* @__PURE__ */ new Map();
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      if (childNode.tagName === Elem.StringDictExItem) {
        this.readItem(childNode, customData);
      }
    }
    return customData;
  }
  static write(parentNode, ctx, customData) {
    if (!customData) {
      return;
    }
    const node = addChildNode(parentNode, Elem.CustomData);
    for (const [key, item] of customData) {
      if (item?.value) {
        const itemNode = addChildNode(node, Elem.StringDictExItem);
        setText(addChildNode(itemNode, Elem.Key), key);
        setText(addChildNode(itemNode, Elem.Value), item.value);
        if (item.lastModified && ctx.kdbx.versionIsAtLeast(4, 1)) {
          setDate(
            addChildNode(itemNode, Elem.LastModTime),
            item.lastModified
          );
        }
      }
    }
  }
  static readItem(node, customData) {
    let key, value, lastModified;
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      switch (childNode.tagName) {
        case Elem.Key:
          key = getText(childNode);
          break;
        case Elem.Value:
          value = getText(childNode);
          break;
        case Elem.LastModTime:
          lastModified = getDate(childNode);
          break;
      }
    }
    if (key && value !== void 0) {
      const item = { value };
      if (lastModified) {
        item.lastModified = lastModified;
      }
      customData.set(key, item);
    }
  }
};

// node_modules/kdbxweb/lib/format/kdbx-entry.ts
var KdbxEntry = class _KdbxEntry {
  uuid = new KdbxUuid();
  icon;
  customIcon;
  fgColor;
  bgColor;
  overrideUrl;
  tags = [];
  times = new KdbxTimes();
  fields = /* @__PURE__ */ new Map();
  binaries = /* @__PURE__ */ new Map();
  autoType = {
    enabled: true,
    obfuscation: AutoTypeObfuscationOptions.None,
    items: []
  };
  history = [];
  parentGroup;
  previousParentGroup;
  customData;
  qualityCheck;
  _editState;
  get lastModTime() {
    return this.times.lastModTime?.getTime() ?? 0;
  }
  get locationChanged() {
    return this.times.locationChanged?.getTime() ?? 0;
  }
  readNode(node, ctx) {
    switch (node.tagName) {
      case Elem.Uuid:
        this.uuid = getUuid(node) ?? new KdbxUuid();
        break;
      case Elem.Icon:
        this.icon = getNumber(node) || Icons.Key;
        break;
      case Elem.CustomIconID:
        this.customIcon = getUuid(node);
        break;
      case Elem.FgColor:
        this.fgColor = getText(node);
        break;
      case Elem.BgColor:
        this.bgColor = getText(node);
        break;
      case Elem.OverrideUrl:
        this.overrideUrl = getText(node);
        break;
      case Elem.Tags:
        this.tags = getTags(node);
        break;
      case Elem.Times:
        this.times = KdbxTimes.read(node);
        break;
      case Elem.String:
        this.readField(node);
        break;
      case Elem.Binary:
        this.readBinary(node, ctx);
        break;
      case Elem.AutoType:
        this.readAutoType(node);
        break;
      case Elem.History:
        this.readHistory(node, ctx);
        break;
      case Elem.CustomData:
        this.readCustomData(node);
        break;
      case Elem.QualityCheck:
        this.qualityCheck = getBoolean(node) ?? void 0;
        break;
      case Elem.PreviousParentGroup:
        this.previousParentGroup = getUuid(node);
        break;
    }
  }
  readField(node) {
    const keyNode = getChildNode(node, Elem.Key), valueNode = getChildNode(node, Elem.Value);
    if (keyNode && valueNode) {
      const key = getText(keyNode), value = getProtectedText(valueNode);
      if (key) {
        this.fields.set(key, value || "");
      }
    }
  }
  writeFields(parentNode) {
    for (const [field, value] of this.fields) {
      if (value !== void 0 && value !== null) {
        const node = addChildNode(parentNode, Elem.String);
        setText(addChildNode(node, Elem.Key), field);
        setProtectedText(addChildNode(node, Elem.Value), value);
      }
    }
  }
  readBinary(node, ctx) {
    const keyNode = getChildNode(node, Elem.Key), valueNode = getChildNode(node, Elem.Value);
    if (keyNode && valueNode) {
      const key = getText(keyNode), value = getProtectedBinary(valueNode);
      if (key && value) {
        if (KdbxBinaries.isKdbxBinaryRef(value)) {
          const binary = ctx.kdbx.binaries.getByRef(value);
          if (binary) {
            this.binaries.set(key, binary);
          }
        } else {
          this.binaries.set(key, value);
        }
      }
    }
  }
  writeBinaries(parentNode, ctx) {
    for (const [id, data] of this.binaries) {
      let bin;
      if (KdbxBinaries.isKdbxBinaryWithHash(data)) {
        const binaryRef = ctx.kdbx.binaries.getRefByHash(data.hash);
        if (!binaryRef) {
          return;
        }
        bin = binaryRef;
      } else {
        bin = data;
      }
      const node = addChildNode(parentNode, Elem.Binary);
      setText(addChildNode(node, Elem.Key), id);
      setProtectedBinary(addChildNode(node, Elem.Value), bin);
    }
  }
  readAutoType(node) {
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      switch (childNode.tagName) {
        case Elem.AutoTypeEnabled:
          this.autoType.enabled = getBoolean(childNode) ?? true;
          break;
        case Elem.AutoTypeObfuscation:
          this.autoType.obfuscation = getNumber(childNode) || AutoTypeObfuscationOptions.None;
          break;
        case Elem.AutoTypeDefaultSeq:
          this.autoType.defaultSequence = getText(childNode);
          break;
        case Elem.AutoTypeItem:
          this.readAutoTypeItem(childNode);
          break;
      }
    }
  }
  readAutoTypeItem(node) {
    let window = "";
    let keystrokeSequence = "";
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      switch (childNode.tagName) {
        case Elem.Window:
          window = getText(childNode) || "";
          break;
        case Elem.KeystrokeSequence:
          keystrokeSequence = getText(childNode) || "";
          break;
      }
    }
    if (window && keystrokeSequence) {
      this.autoType.items.push({ window, keystrokeSequence });
    }
  }
  writeAutoType(parentNode) {
    const node = addChildNode(parentNode, Elem.AutoType);
    setBoolean(
      addChildNode(node, Elem.AutoTypeEnabled),
      this.autoType.enabled
    );
    setNumber(
      addChildNode(node, Elem.AutoTypeObfuscation),
      this.autoType.obfuscation || AutoTypeObfuscationOptions.None
    );
    if (this.autoType.defaultSequence) {
      setText(
        addChildNode(node, Elem.AutoTypeDefaultSeq),
        this.autoType.defaultSequence
      );
    }
    for (let i2 = 0; i2 < this.autoType.items.length; i2++) {
      const item = this.autoType.items[i2];
      const itemNode = addChildNode(node, Elem.AutoTypeItem);
      setText(addChildNode(itemNode, Elem.Window), item.window);
      setText(
        addChildNode(itemNode, Elem.KeystrokeSequence),
        item.keystrokeSequence
      );
    }
  }
  readHistory(node, ctx) {
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      switch (childNode.tagName) {
        case Elem.Entry:
          this.history.push(_KdbxEntry.read(childNode, ctx));
          break;
      }
    }
  }
  writeHistory(parentNode, ctx) {
    const historyNode = addChildNode(parentNode, Elem.History);
    for (const historyEntry of this.history) {
      historyEntry.write(historyNode, ctx);
    }
  }
  readCustomData(node) {
    this.customData = KdbxCustomData.read(node);
  }
  writeCustomData(parentNode, ctx) {
    if (this.customData) {
      KdbxCustomData.write(parentNode, ctx, this.customData);
    }
  }
  setField(name, str, secure = false) {
    this.fields.set(name, secure ? ProtectedValue.fromString(str) : str);
  }
  addHistoryTombstone(isAdded, dt) {
    if (!this._editState) {
      this._editState = { added: [], deleted: [] };
    }
    this._editState[isAdded ? "added" : "deleted"].push(dt.getTime());
  }
  write(parentNode, ctx) {
    const node = addChildNode(parentNode, Elem.Entry);
    setUuid(addChildNode(node, Elem.Uuid), this.uuid);
    setNumber(addChildNode(node, Elem.Icon), this.icon || Icons.Key);
    if (this.customIcon) {
      setUuid(
        addChildNode(node, Elem.CustomIconID),
        this.customIcon
      );
    }
    setText(addChildNode(node, Elem.FgColor), this.fgColor);
    setText(addChildNode(node, Elem.BgColor), this.bgColor);
    setText(addChildNode(node, Elem.OverrideUrl), this.overrideUrl);
    setTags(addChildNode(node, Elem.Tags), this.tags);
    if (typeof this.qualityCheck === "boolean" && ctx.kdbx.versionIsAtLeast(4, 1)) {
      setBoolean(
        addChildNode(node, Elem.QualityCheck),
        this.qualityCheck
      );
    }
    if (this.previousParentGroup !== void 0 && ctx.kdbx.versionIsAtLeast(4, 1)) {
      setUuid(
        addChildNode(node, Elem.PreviousParentGroup),
        this.previousParentGroup
      );
    }
    this.times.write(node, ctx);
    this.writeFields(node);
    this.writeBinaries(node, ctx);
    this.writeAutoType(node);
    this.writeCustomData(node, ctx);
    if (parentNode.tagName !== Elem.History) {
      this.writeHistory(node, ctx);
    }
  }
  pushHistory() {
    const historyEntry = new _KdbxEntry();
    historyEntry.copyFrom(this);
    this.history.push(historyEntry);
    if (historyEntry.times.lastModTime) {
      this.addHistoryTombstone(true, historyEntry.times.lastModTime);
    }
  }
  removeHistory(index, count = 1) {
    for (let ix = index; ix < index + count; ix++) {
      if (ix < this.history.length) {
        const lastModTime = this.history[ix].times.lastModTime;
        if (lastModTime) {
          this.addHistoryTombstone(false, lastModTime);
        }
      }
    }
    this.history.splice(index, count);
  }
  copyFrom(entry) {
    this.uuid = entry.uuid;
    this.icon = entry.icon;
    this.customIcon = entry.customIcon;
    this.fgColor = entry.fgColor;
    this.bgColor = entry.bgColor;
    this.overrideUrl = entry.overrideUrl;
    this.tags = entry.tags.slice();
    this.times = entry.times.clone();
    this.fields = /* @__PURE__ */ new Map();
    for (const [name, value] of entry.fields) {
      if (value instanceof ProtectedValue) {
        this.fields.set(name, value.clone());
      } else {
        this.fields.set(name, value);
      }
    }
    this.binaries = /* @__PURE__ */ new Map();
    for (const [name, value] of entry.binaries) {
      if (value instanceof ProtectedValue) {
        this.binaries.set(name, value.clone());
      } else if (KdbxBinaries.isKdbxBinaryWithHash(value)) {
        this.binaries.set(name, { hash: value.hash, value: value.value });
      } else {
        this.binaries.set(name, value);
      }
    }
    this.autoType = JSON.parse(JSON.stringify(entry.autoType));
  }
  merge(objectMap) {
    const remoteEntry = objectMap.remoteEntries.get(this.uuid.id);
    if (!remoteEntry) {
      return;
    }
    const remoteHistory = remoteEntry.history.slice();
    if (this.lastModTime < remoteEntry.lastModTime) {
      this.pushHistory();
      this.copyFrom(remoteEntry);
    } else if (this.lastModTime > remoteEntry.lastModTime) {
      const existsInHistory = this.history.some((historyEntry) => {
        return historyEntry.lastModTime === remoteEntry.lastModTime;
      });
      if (!existsInHistory) {
        const historyEntry = new _KdbxEntry();
        historyEntry.copyFrom(remoteEntry);
        remoteHistory.push(historyEntry);
      }
    }
    this.history = this.mergeHistory(remoteHistory, remoteEntry.lastModTime);
  }
  /**
   * Merge entry history with remote entry history
   * Tombstones are stored locally and must be immediately discarded by replica after successful upstream push.
   * It's client responsibility, to save and load tombstones for local replica, and to clear them after successful upstream push.
   *
   * Implements remove-win OR-set CRDT with local tombstones stored in _editState.
   *
   * Format doesn't allow saving tombstones for history entries, so they are stored locally.
   * Any unmodified state from past or modifications of current state synced with central upstream will be successfully merged.
   * Assumes there's only one central upstream, may produce inconsistencies while merging outdated replica outside main upstream.
   * Phantom entries and phantom deletions will appear if remote replica checked out an old state and has just added a new state.
   * If a client is using central upstream for sync, the remote replica must first sync it state and
   * only after it update the upstream, so this should never happen.
   *
   * References:
   *
   * An Optimized Conflict-free Replicated Set arXiv:1210.3368 [cs.DC]
   * http://arxiv.org/abs/1210.3368
   *
   * Gene T. J. Wuu and Arthur J. Bernstein. Efficient solutions to the replicated log and dictionary
   * problems. In Symp. on Principles of Dist. Comp. (PODC), pages 233–242, Vancouver, BC, Canada, August 1984.
   * https://pages.lip6.fr/Marc.Shapiro/papers/RR-7687.pdf
   */
  mergeHistory(remoteHistory, remoteLastModTime) {
    this.history.sort((x2, y) => x2.lastModTime - y.lastModTime);
    remoteHistory.sort((x2, y) => x2.lastModTime - y.lastModTime);
    let historyIx = 0, remoteHistoryIx = 0;
    const newHistory = [];
    while (historyIx < this.history.length || remoteHistoryIx < remoteHistory.length) {
      const historyEntry = this.history[historyIx], remoteHistoryEntry = remoteHistory[remoteHistoryIx], entryTime = historyEntry && historyEntry.lastModTime, remoteEntryTime = remoteHistoryEntry && remoteHistoryEntry.lastModTime;
      if (entryTime === remoteEntryTime) {
        newHistory.push(historyEntry);
        historyIx++;
        remoteHistoryIx++;
        continue;
      }
      if (!historyEntry || entryTime > remoteEntryTime) {
        if (!this._editState || this._editState.deleted.indexOf(remoteEntryTime) < 0) {
          const remoteHistoryEntryClone = new _KdbxEntry();
          remoteHistoryEntryClone.copyFrom(remoteHistoryEntry);
          newHistory.push(remoteHistoryEntryClone);
        }
        remoteHistoryIx++;
        continue;
      }
      if (this._editState && this._editState.added.indexOf(entryTime) >= 0) {
        newHistory.push(historyEntry);
      } else if (entryTime > remoteLastModTime) {
        newHistory.push(historyEntry);
      }
      historyIx++;
    }
    return newHistory;
  }
  static create(meta, parentGroup) {
    const entry = new _KdbxEntry();
    entry.uuid = KdbxUuid.random();
    entry.icon = Icons.Key;
    entry.times = KdbxTimes.create();
    entry.parentGroup = parentGroup;
    entry.setField("Title", "", meta.memoryProtection.title);
    entry.setField("UserName", meta.defaultUser || "", meta.memoryProtection.userName);
    entry.setField("Password", "", meta.memoryProtection.password);
    entry.setField("URL", "", meta.memoryProtection.url);
    entry.setField("Notes", "", meta.memoryProtection.notes);
    entry.autoType.enabled = typeof parentGroup.enableAutoType === "boolean" ? parentGroup.enableAutoType : true;
    entry.autoType.obfuscation = AutoTypeObfuscationOptions.None;
    return entry;
  }
  static read(xmlNode, ctx, parentGroup) {
    const entry = new _KdbxEntry();
    for (let i2 = 0, cn = xmlNode.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      if (childNode.tagName) {
        entry.readNode(childNode, ctx);
      }
    }
    if (entry.uuid.empty) {
      entry.uuid = KdbxUuid.random();
      for (let j = 0; j < entry.history.length; j++) {
        entry.history[j].uuid = entry.uuid;
      }
    }
    entry.parentGroup = parentGroup;
    return entry;
  }
};

// node_modules/kdbxweb/lib/format/kdbx-group.ts
var KdbxGroup = class _KdbxGroup {
  uuid = new KdbxUuid();
  name;
  notes;
  icon;
  customIcon;
  tags = [];
  times = new KdbxTimes();
  expanded;
  defaultAutoTypeSeq;
  enableAutoType;
  enableSearching;
  lastTopVisibleEntry;
  groups = [];
  entries = [];
  parentGroup;
  previousParentGroup;
  customData;
  get lastModTime() {
    return this.times.lastModTime?.getTime() ?? 0;
  }
  get locationChanged() {
    return this.times.locationChanged?.getTime() ?? 0;
  }
  readNode(node, ctx) {
    switch (node.tagName) {
      case Elem.Uuid:
        this.uuid = getUuid(node) ?? new KdbxUuid();
        break;
      case Elem.Name:
        this.name = getText(node);
        break;
      case Elem.Notes:
        this.notes = getText(node);
        break;
      case Elem.Icon:
        this.icon = getNumber(node);
        break;
      case Elem.CustomIconID:
        this.customIcon = getUuid(node);
        break;
      case Elem.Tags:
        this.tags = getTags(node);
        break;
      case Elem.Times:
        this.times = KdbxTimes.read(node);
        break;
      case Elem.IsExpanded:
        this.expanded = getBoolean(node) ?? void 0;
        break;
      case Elem.GroupDefaultAutoTypeSeq:
        this.defaultAutoTypeSeq = getText(node);
        break;
      case Elem.EnableAutoType:
        this.enableAutoType = getBoolean(node);
        break;
      case Elem.EnableSearching:
        this.enableSearching = getBoolean(node);
        break;
      case Elem.LastTopVisibleEntry:
        this.lastTopVisibleEntry = getUuid(node);
        break;
      case Elem.Group:
        this.groups.push(_KdbxGroup.read(node, ctx, this));
        break;
      case Elem.Entry:
        this.entries.push(KdbxEntry.read(node, ctx, this));
        break;
      case Elem.CustomData:
        this.customData = KdbxCustomData.read(node);
        break;
      case Elem.PreviousParentGroup:
        this.previousParentGroup = getUuid(node);
        break;
    }
  }
  write(parentNode, ctx) {
    const node = addChildNode(parentNode, Elem.Group);
    setUuid(addChildNode(node, Elem.Uuid), this.uuid);
    setText(addChildNode(node, Elem.Name), this.name);
    setText(addChildNode(node, Elem.Notes), this.notes);
    setNumber(addChildNode(node, Elem.Icon), this.icon);
    if (this.tags.length && ctx.kdbx.versionIsAtLeast(4, 1)) {
      setTags(addChildNode(node, Elem.Tags), this.tags);
    }
    if (this.customIcon) {
      setUuid(
        addChildNode(node, Elem.CustomIconID),
        this.customIcon
      );
    }
    if (this.previousParentGroup !== void 0 && ctx.kdbx.versionIsAtLeast(4, 1)) {
      setUuid(
        addChildNode(node, Elem.PreviousParentGroup),
        this.previousParentGroup
      );
    }
    if (this.customData) {
      KdbxCustomData.write(node, ctx, this.customData);
    }
    this.times.write(node, ctx);
    setBoolean(addChildNode(node, Elem.IsExpanded), this.expanded);
    setText(
      addChildNode(node, Elem.GroupDefaultAutoTypeSeq),
      this.defaultAutoTypeSeq
    );
    setBoolean(
      addChildNode(node, Elem.EnableAutoType),
      this.enableAutoType
    );
    setBoolean(
      addChildNode(node, Elem.EnableSearching),
      this.enableSearching
    );
    setUuid(
      addChildNode(node, Elem.LastTopVisibleEntry),
      this.lastTopVisibleEntry
    );
    for (const group of this.groups) {
      group.write(node, ctx);
    }
    for (const entry of this.entries) {
      entry.write(node, ctx);
    }
  }
  *allGroups() {
    yield this;
    for (const group of this.groups) {
      for (const g of group.allGroups()) {
        yield g;
      }
    }
  }
  *allEntries() {
    for (const group of this.allGroups()) {
      for (const entry of group.entries) {
        yield entry;
      }
    }
  }
  *allGroupsAndEntries() {
    yield this;
    for (const entry of this.entries) {
      yield entry;
    }
    for (const group of this.groups) {
      for (const item of group.allGroupsAndEntries()) {
        yield item;
      }
    }
  }
  merge(objectMap) {
    const remoteGroup = objectMap.remoteGroups.get(this.uuid.id);
    if (!remoteGroup) {
      return;
    }
    if (remoteGroup.lastModTime > this.lastModTime) {
      this.copyFrom(remoteGroup);
    }
    this.groups = this.mergeCollection(
      this.groups,
      remoteGroup.groups,
      objectMap.groups,
      objectMap.remoteGroups,
      objectMap.deleted
    );
    this.entries = this.mergeCollection(
      this.entries,
      remoteGroup.entries,
      objectMap.entries,
      objectMap.remoteEntries,
      objectMap.deleted
    );
    for (const group of this.groups) {
      group.merge(objectMap);
    }
    for (const entry of this.entries) {
      entry.merge(objectMap);
    }
  }
  /**
   * Merge object collection with remote collection
   * Implements 2P-set CRDT with tombstones stored in objectMap.deleted
   * Assumes tombstones are already merged
   */
  mergeCollection(collection, remoteCollection, objectMapItems, remoteObjectMapItems, deletedObjects) {
    const newItems = [];
    for (const item of collection) {
      if (!item.uuid || deletedObjects.has(item.uuid.id)) {
        continue;
      }
      const remoteItem = remoteObjectMapItems.get(item.uuid.id);
      if (!remoteItem) {
        newItems.push(item);
      } else if (remoteItem.locationChanged <= item.locationChanged) {
        newItems.push(item);
      }
    }
    let ix = -1;
    for (const remoteItem of remoteCollection) {
      ix++;
      if (!remoteItem.uuid || deletedObjects.has(remoteItem.uuid.id)) {
        continue;
      }
      const item = objectMapItems.get(remoteItem.uuid.id);
      if (item && remoteItem.locationChanged > item.locationChanged) {
        item.parentGroup = this;
        newItems.splice(_KdbxGroup.findInsertIx(newItems, remoteCollection, ix), 0, item);
      } else if (!item) {
        let newItem;
        if (remoteItem instanceof _KdbxGroup) {
          const group = new _KdbxGroup();
          group.copyFrom(remoteItem);
          newItem = group;
        } else if (remoteItem instanceof KdbxEntry) {
          const entry = new KdbxEntry();
          entry.copyFrom(remoteItem);
          newItem = entry;
        } else {
          continue;
        }
        newItem.parentGroup = this;
        newItems.splice(_KdbxGroup.findInsertIx(newItems, remoteCollection, ix), 0, newItem);
      }
    }
    return newItems;
  }
  /**
   * Finds a best place to insert new item into collection
   */
  static findInsertIx(dst, src, srcIx) {
    let selectedIx = dst.length, selectedScore = -1;
    for (let dstIx = 0; dstIx <= dst.length; dstIx++) {
      let score = 0;
      const srcPrev = srcIx > 0 ? src[srcIx - 1].uuid.id : void 0, srcNext = srcIx + 1 < src.length ? src[srcIx + 1].uuid.id : void 0, dstPrev = dstIx > 0 ? dst[dstIx - 1].uuid.id : void 0, dstNext = dstIx < dst.length ? dst[dstIx].uuid.id : void 0;
      if (!srcPrev && !dstPrev) {
        score += 1;
      } else if (srcPrev === dstPrev) {
        score += 5;
      }
      if (!srcNext && !dstNext) {
        score += 2;
      } else if (srcNext === dstNext) {
        score += 5;
      }
      if (score > selectedScore) {
        selectedIx = dstIx;
        selectedScore = score;
      }
    }
    return selectedIx;
  }
  copyFrom(group) {
    this.uuid = group.uuid;
    this.name = group.name;
    this.notes = group.notes;
    this.icon = group.icon;
    this.customIcon = group.customIcon;
    this.times = group.times.clone();
    this.expanded = group.expanded;
    this.defaultAutoTypeSeq = group.defaultAutoTypeSeq;
    this.enableAutoType = group.enableAutoType;
    this.enableSearching = group.enableSearching;
    this.lastTopVisibleEntry = group.lastTopVisibleEntry;
  }
  static create(name, parentGroup) {
    const group = new _KdbxGroup();
    group.uuid = KdbxUuid.random();
    group.icon = Icons.Folder;
    group.times = KdbxTimes.create();
    group.name = name;
    group.parentGroup = parentGroup;
    group.expanded = true;
    group.enableAutoType = null;
    group.enableSearching = null;
    group.lastTopVisibleEntry = new KdbxUuid();
    return group;
  }
  static read(xmlNode, ctx, parentGroup) {
    const grp = new _KdbxGroup();
    for (let i2 = 0, cn = xmlNode.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      if (childNode.tagName) {
        grp.readNode(childNode, ctx);
      }
    }
    if (grp.uuid.empty) {
      grp.uuid = KdbxUuid.random();
    }
    grp.parentGroup = parentGroup;
    return grp;
  }
};

// node_modules/kdbxweb/lib/format/kdbx-meta.ts
var MetaConst = {
  Generator: "KdbxWeb"
};
var KdbxMeta = class _KdbxMeta {
  generator;
  headerHash;
  settingsChanged;
  _name;
  nameChanged;
  _desc;
  descChanged;
  _defaultUser;
  defaultUserChanged;
  _mntncHistoryDays;
  _color;
  keyChanged;
  _keyChangeRec;
  _keyChangeForce;
  _recycleBinEnabled;
  _recycleBinUuid;
  recycleBinChanged;
  _entryTemplatesGroup;
  entryTemplatesGroupChanged;
  _historyMaxItems;
  _historyMaxSize;
  _lastSelectedGroup;
  _lastTopVisibleGroup;
  _memoryProtection = {};
  customData = /* @__PURE__ */ new Map();
  customIcons = /* @__PURE__ */ new Map();
  _editState;
  get editState() {
    return this._editState;
  }
  set editState(value) {
    this._editState = value;
  }
  getOrCreateEditState() {
    if (!this._editState) {
      this._editState = {};
    }
    return this._editState;
  }
  get name() {
    return this._name;
  }
  set name(value) {
    if (value !== this._name) {
      this._name = value;
      this.nameChanged = /* @__PURE__ */ new Date();
    }
  }
  get desc() {
    return this._desc;
  }
  set desc(value) {
    if (value !== this._desc) {
      this._desc = value;
      this.descChanged = /* @__PURE__ */ new Date();
    }
  }
  get defaultUser() {
    return this._defaultUser;
  }
  set defaultUser(value) {
    if (value !== this._defaultUser) {
      this._defaultUser = value;
      this.defaultUserChanged = /* @__PURE__ */ new Date();
    }
  }
  get mntncHistoryDays() {
    return this._mntncHistoryDays;
  }
  set mntncHistoryDays(value) {
    if (value !== this._mntncHistoryDays) {
      this._mntncHistoryDays = value;
      this.getOrCreateEditState().mntncHistoryDaysChanged = /* @__PURE__ */ new Date();
    }
  }
  get color() {
    return this._color;
  }
  set color(value) {
    if (value !== this._color) {
      this._color = value;
      this.getOrCreateEditState().colorChanged = /* @__PURE__ */ new Date();
    }
  }
  get keyChangeRec() {
    return this._keyChangeRec;
  }
  set keyChangeRec(value) {
    if (value !== this._keyChangeRec) {
      this._keyChangeRec = value;
      this.getOrCreateEditState().keyChangeRecChanged = /* @__PURE__ */ new Date();
    }
  }
  get keyChangeForce() {
    return this._keyChangeForce;
  }
  set keyChangeForce(value) {
    if (value !== this._keyChangeForce) {
      this._keyChangeForce = value;
      this.getOrCreateEditState().keyChangeForceChanged = /* @__PURE__ */ new Date();
    }
  }
  get recycleBinEnabled() {
    return this._recycleBinEnabled;
  }
  set recycleBinEnabled(value) {
    if (value !== this._recycleBinEnabled) {
      this._recycleBinEnabled = value;
      this.recycleBinChanged = /* @__PURE__ */ new Date();
    }
  }
  get recycleBinUuid() {
    return this._recycleBinUuid;
  }
  set recycleBinUuid(value) {
    if (value !== this._recycleBinUuid) {
      this._recycleBinUuid = value;
      this.recycleBinChanged = /* @__PURE__ */ new Date();
    }
  }
  get entryTemplatesGroup() {
    return this._entryTemplatesGroup;
  }
  set entryTemplatesGroup(value) {
    if (value !== this._entryTemplatesGroup) {
      this._entryTemplatesGroup = value;
      this.entryTemplatesGroupChanged = /* @__PURE__ */ new Date();
    }
  }
  get historyMaxItems() {
    return this._historyMaxItems;
  }
  set historyMaxItems(value) {
    if (value !== this._historyMaxItems) {
      this._historyMaxItems = value;
      this.getOrCreateEditState().historyMaxItemsChanged = /* @__PURE__ */ new Date();
    }
  }
  get historyMaxSize() {
    return this._historyMaxSize;
  }
  set historyMaxSize(value) {
    if (value !== this._historyMaxSize) {
      this._historyMaxSize = value;
      this.getOrCreateEditState().historyMaxSizeChanged = /* @__PURE__ */ new Date();
    }
  }
  get lastSelectedGroup() {
    return this._lastSelectedGroup;
  }
  set lastSelectedGroup(value) {
    if (value !== this._lastSelectedGroup) {
      this._lastSelectedGroup = value;
      this.getOrCreateEditState().lastSelectedGroupChanged = /* @__PURE__ */ new Date();
    }
  }
  get lastTopVisibleGroup() {
    return this._lastTopVisibleGroup;
  }
  set lastTopVisibleGroup(value) {
    if (value !== this._lastTopVisibleGroup) {
      this._lastTopVisibleGroup = value;
      this.getOrCreateEditState().lastTopVisibleGroupChanged = /* @__PURE__ */ new Date();
    }
  }
  get memoryProtection() {
    return this._memoryProtection;
  }
  set memoryProtection(value) {
    if (value !== this._memoryProtection) {
      this._memoryProtection = value;
      this.getOrCreateEditState().memoryProtectionChanged = /* @__PURE__ */ new Date();
    }
  }
  readNode(node, ctx) {
    switch (node.tagName) {
      case Elem.Generator:
        this.generator = getText(node);
        break;
      case Elem.HeaderHash:
        this.headerHash = getBytes(node);
        break;
      case Elem.SettingsChanged:
        this.settingsChanged = getDate(node);
        break;
      case Elem.DbName:
        this._name = getText(node);
        break;
      case Elem.DbNameChanged:
        this.nameChanged = getDate(node);
        break;
      case Elem.DbDesc:
        this._desc = getText(node);
        break;
      case Elem.DbDescChanged:
        this.descChanged = getDate(node);
        break;
      case Elem.DbDefaultUser:
        this._defaultUser = getText(node);
        break;
      case Elem.DbDefaultUserChanged:
        this.defaultUserChanged = getDate(node);
        break;
      case Elem.DbMntncHistoryDays:
        this._mntncHistoryDays = getNumber(node);
        break;
      case Elem.DbColor:
        this._color = getText(node);
        break;
      case Elem.DbKeyChanged:
        this.keyChanged = getDate(node);
        break;
      case Elem.DbKeyChangeRec:
        this._keyChangeRec = getNumber(node);
        break;
      case Elem.DbKeyChangeForce:
        this._keyChangeForce = getNumber(node);
        break;
      case Elem.RecycleBinEnabled:
        this._recycleBinEnabled = getBoolean(node) ?? void 0;
        break;
      case Elem.RecycleBinUuid:
        this._recycleBinUuid = getUuid(node);
        break;
      case Elem.RecycleBinChanged:
        this.recycleBinChanged = getDate(node);
        break;
      case Elem.EntryTemplatesGroup:
        this._entryTemplatesGroup = getUuid(node);
        break;
      case Elem.EntryTemplatesGroupChanged:
        this.entryTemplatesGroupChanged = getDate(node);
        break;
      case Elem.HistoryMaxItems:
        this._historyMaxItems = getNumber(node);
        break;
      case Elem.HistoryMaxSize:
        this._historyMaxSize = getNumber(node);
        break;
      case Elem.LastSelectedGroup:
        this._lastSelectedGroup = getUuid(node);
        break;
      case Elem.LastTopVisibleGroup:
        this._lastTopVisibleGroup = getUuid(node);
        break;
      case Elem.MemoryProt:
        this.readMemoryProtection(node);
        break;
      case Elem.CustomIcons:
        this.readCustomIcons(node);
        break;
      case Elem.Binaries:
        this.readBinaries(node, ctx);
        break;
      case Elem.CustomData:
        this.readCustomData(node);
        break;
    }
  }
  readMemoryProtection(node) {
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      switch (childNode.tagName) {
        case Elem.ProtTitle:
          this.memoryProtection.title = getBoolean(childNode) ?? void 0;
          break;
        case Elem.ProtUserName:
          this.memoryProtection.userName = getBoolean(childNode) ?? void 0;
          break;
        case Elem.ProtPassword:
          this.memoryProtection.password = getBoolean(childNode) ?? void 0;
          break;
        case Elem.ProtUrl:
          this.memoryProtection.url = getBoolean(childNode) ?? void 0;
          break;
        case Elem.ProtNotes:
          this.memoryProtection.notes = getBoolean(childNode) ?? void 0;
          break;
      }
    }
  }
  writeMemoryProtection(parentNode) {
    const node = addChildNode(parentNode, Elem.MemoryProt);
    setBoolean(
      addChildNode(node, Elem.ProtTitle),
      this.memoryProtection.title
    );
    setBoolean(
      addChildNode(node, Elem.ProtUserName),
      this.memoryProtection.userName
    );
    setBoolean(
      addChildNode(node, Elem.ProtPassword),
      this.memoryProtection.password
    );
    setBoolean(
      addChildNode(node, Elem.ProtUrl),
      this.memoryProtection.url
    );
    setBoolean(
      addChildNode(node, Elem.ProtNotes),
      this.memoryProtection.notes
    );
  }
  readCustomIcons(node) {
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      if (childNode.tagName === Elem.CustomIconItem) {
        this.readCustomIcon(childNode);
      }
    }
  }
  readCustomIcon(node) {
    let uuid, data, name, lastModified;
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      switch (childNode.tagName) {
        case Elem.CustomIconItemID:
          uuid = getUuid(childNode);
          break;
        case Elem.CustomIconItemData:
          data = getBytes(childNode);
          break;
        case Elem.CustomIconItemName:
          name = getText(childNode) ?? void 0;
          break;
        case Elem.LastModTime:
          lastModified = getDate(childNode);
          break;
      }
    }
    if (uuid && data) {
      this.customIcons.set(uuid.id, { data, name, lastModified });
    }
  }
  writeCustomIcons(parentNode, ctx) {
    const node = addChildNode(parentNode, Elem.CustomIcons);
    for (const [uuid, { data, name, lastModified }] of this.customIcons) {
      if (data) {
        const itemNode = addChildNode(node, Elem.CustomIconItem);
        setUuid(
          addChildNode(itemNode, Elem.CustomIconItemID),
          uuid
        );
        setBytes(
          addChildNode(itemNode, Elem.CustomIconItemData),
          data
        );
        if (ctx.kdbx.versionIsAtLeast(4, 1)) {
          if (name) {
            setText(
              addChildNode(itemNode, Elem.CustomIconItemName),
              name
            );
          }
          if (lastModified) {
            setDate(
              addChildNode(itemNode, Elem.LastModTime),
              lastModified
            );
          }
        }
      }
    }
  }
  readBinaries(node, ctx) {
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      if (childNode.tagName === Elem.Binary) {
        this.readBinary(childNode, ctx);
      }
    }
  }
  readBinary(node, ctx) {
    const id = node.getAttribute(Attr.Id);
    const binary = getProtectedBinary(node);
    if (id && binary) {
      if (KdbxBinaries.isKdbxBinaryRef(binary)) {
        throw new KdbxError(ErrorCodes.FileCorrupt, "binary ref in meta");
      }
      ctx.kdbx.binaries.addWithId(id, binary);
    }
  }
  writeBinaries(parentNode, ctx) {
    const node = addChildNode(parentNode, Elem.Binaries);
    const binaries = ctx.kdbx.binaries.getAll();
    for (const binary of binaries) {
      const itemNode = addChildNode(node, Elem.Binary);
      itemNode.setAttribute(Attr.Id, binary.ref);
      setProtectedBinary(itemNode, binary.value);
    }
  }
  readCustomData(node) {
    this.customData = KdbxCustomData.read(node);
  }
  writeCustomData(parentNode, ctx) {
    KdbxCustomData.write(parentNode, ctx, this.customData);
  }
  write(parentNode, ctx) {
    this.generator = MetaConst.Generator;
    const node = addChildNode(parentNode, Elem.Meta);
    setText(addChildNode(node, Elem.Generator), MetaConst.Generator);
    if (ctx.kdbx.versionMajor < 4) {
      setBytes(
        addChildNode(node, Elem.HeaderHash),
        this.headerHash
      );
    } else if (this.settingsChanged) {
      ctx.setXmlDate(
        addChildNode(node, Elem.SettingsChanged),
        this.settingsChanged
      );
    }
    setText(addChildNode(node, Elem.DbName), this.name);
    ctx.setXmlDate(addChildNode(node, Elem.DbNameChanged), this.nameChanged);
    setText(addChildNode(node, Elem.DbDesc), this.desc);
    ctx.setXmlDate(addChildNode(node, Elem.DbDescChanged), this.descChanged);
    setText(
      addChildNode(node, Elem.DbDefaultUser),
      this.defaultUser
    );
    ctx.setXmlDate(
      addChildNode(node, Elem.DbDefaultUserChanged),
      this.defaultUserChanged
    );
    setNumber(
      addChildNode(node, Elem.DbMntncHistoryDays),
      this.mntncHistoryDays
    );
    setText(addChildNode(node, Elem.DbColor), this.color);
    ctx.setXmlDate(addChildNode(node, Elem.DbKeyChanged), this.keyChanged);
    setNumber(
      addChildNode(node, Elem.DbKeyChangeRec),
      this.keyChangeRec
    );
    setNumber(
      addChildNode(node, Elem.DbKeyChangeForce),
      this.keyChangeForce
    );
    setBoolean(
      addChildNode(node, Elem.RecycleBinEnabled),
      this.recycleBinEnabled
    );
    setUuid(
      addChildNode(node, Elem.RecycleBinUuid),
      this.recycleBinUuid
    );
    ctx.setXmlDate(
      addChildNode(node, Elem.RecycleBinChanged),
      this.recycleBinChanged
    );
    setUuid(
      addChildNode(node, Elem.EntryTemplatesGroup),
      this.entryTemplatesGroup
    );
    ctx.setXmlDate(
      addChildNode(node, Elem.EntryTemplatesGroupChanged),
      this.entryTemplatesGroupChanged
    );
    setNumber(
      addChildNode(node, Elem.HistoryMaxItems),
      this.historyMaxItems
    );
    setNumber(
      addChildNode(node, Elem.HistoryMaxSize),
      this.historyMaxSize
    );
    setUuid(
      addChildNode(node, Elem.LastSelectedGroup),
      this.lastSelectedGroup
    );
    setUuid(
      addChildNode(node, Elem.LastTopVisibleGroup),
      this.lastTopVisibleGroup
    );
    this.writeMemoryProtection(node);
    this.writeCustomIcons(node, ctx);
    if (ctx.exportXml || ctx.kdbx.versionMajor < 4) {
      this.writeBinaries(node, ctx);
    }
    this.writeCustomData(node, ctx);
  }
  merge(remote, objectMap) {
    if (this.needUpdate(remote.nameChanged, this.nameChanged)) {
      this._name = remote.name;
      this.nameChanged = remote.nameChanged;
    }
    if (this.needUpdate(remote.descChanged, this.descChanged)) {
      this._desc = remote.desc;
      this.descChanged = remote.descChanged;
    }
    if (this.needUpdate(remote.defaultUserChanged, this.defaultUserChanged)) {
      this._defaultUser = remote.defaultUser;
      this.defaultUserChanged = remote.defaultUserChanged;
    }
    if (this.needUpdate(remote.keyChanged, this.keyChanged)) {
      this.keyChanged = remote.keyChanged;
    }
    if (this.needUpdate(remote.settingsChanged, this.settingsChanged)) {
      this.settingsChanged = remote.settingsChanged;
    }
    if (this.needUpdate(remote.recycleBinChanged, this.recycleBinChanged)) {
      this._recycleBinEnabled = remote.recycleBinEnabled;
      this._recycleBinUuid = remote.recycleBinUuid;
      this.recycleBinChanged = remote.recycleBinChanged;
    }
    if (this.needUpdate(remote.entryTemplatesGroupChanged, this.entryTemplatesGroupChanged)) {
      this._entryTemplatesGroup = remote.entryTemplatesGroup;
      this.entryTemplatesGroupChanged = remote.entryTemplatesGroupChanged;
    }
    this.mergeMapWithDates(this.customData, remote.customData, objectMap);
    this.mergeMapWithDates(this.customIcons, remote.customIcons, objectMap);
    if (!this._editState?.historyMaxItemsChanged) {
      this.historyMaxItems = remote.historyMaxItems;
    }
    if (!this._editState?.historyMaxSizeChanged) {
      this.historyMaxSize = remote.historyMaxSize;
    }
    if (!this._editState?.keyChangeRecChanged) {
      this.keyChangeRec = remote.keyChangeRec;
    }
    if (!this._editState?.keyChangeForceChanged) {
      this.keyChangeForce = remote.keyChangeForce;
    }
    if (!this._editState?.mntncHistoryDaysChanged) {
      this.mntncHistoryDays = remote.mntncHistoryDays;
    }
    if (!this._editState?.colorChanged) {
      this.color = remote.color;
    }
  }
  mergeMapWithDates(local, remote, objectMap) {
    for (const [key, remoteItem] of remote) {
      const existingItem = local.get(key);
      if (existingItem) {
        if (existingItem.lastModified && remoteItem.lastModified && remoteItem.lastModified > existingItem.lastModified) {
          local.set(key, remoteItem);
        }
      } else if (!objectMap.deleted.has(key)) {
        local.set(key, remoteItem);
      }
    }
  }
  needUpdate(remoteDate, localDate) {
    if (!remoteDate) {
      return false;
    }
    if (!localDate) {
      return true;
    }
    return remoteDate > localDate;
  }
  /**
   * Creates new meta
   * @returns {KdbxMeta}
   */
  static create() {
    const now = /* @__PURE__ */ new Date();
    const meta = new _KdbxMeta();
    meta.generator = MetaConst.Generator;
    meta.settingsChanged = now;
    meta.mntncHistoryDays = Defaults.MntncHistoryDays;
    meta.recycleBinEnabled = true;
    meta.historyMaxItems = Defaults.HistoryMaxItems;
    meta.historyMaxSize = Defaults.HistoryMaxSize;
    meta.nameChanged = now;
    meta.descChanged = now;
    meta.defaultUserChanged = now;
    meta.recycleBinChanged = now;
    meta.keyChangeRec = -1;
    meta.keyChangeForce = -1;
    meta.entryTemplatesGroup = new KdbxUuid();
    meta.entryTemplatesGroupChanged = now;
    meta.memoryProtection = {
      title: false,
      userName: false,
      password: true,
      url: false,
      notes: false
    };
    return meta;
  }
  static read(xmlNode, ctx) {
    const meta = new _KdbxMeta();
    for (let i2 = 0, cn = xmlNode.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      if (childNode.tagName) {
        meta.readNode(childNode, ctx);
      }
    }
    return meta;
  }
};

// node_modules/kdbxweb/lib/format/kdbx-credentials.ts
var KdbxCredentials = class _KdbxCredentials {
  ready;
  passwordHash;
  keyFileHash;
  _challengeResponse;
  constructor(password, keyFile, challengeResponse) {
    this.ready = Promise.all([
      this.setPassword(password),
      this.setKeyFile(keyFile),
      this.setChallengeResponse(challengeResponse)
    ]).then(() => this);
  }
  setPassword(password) {
    if (!password) {
      this.passwordHash = void 0;
      return Promise.resolve();
    } else if (password instanceof ProtectedValue) {
      return password.getHash().then((hash) => {
        this.passwordHash = ProtectedValue.fromBinary(hash);
      });
    } else {
      return Promise.reject(new KdbxError(ErrorCodes.InvalidArg, "password"));
    }
  }
  setKeyFile(keyFile) {
    if (keyFile && !(keyFile instanceof ArrayBuffer) && !(keyFile instanceof Uint8Array)) {
      return Promise.reject(new KdbxError(ErrorCodes.InvalidArg, "keyFile"));
    }
    if (keyFile) {
      if (keyFile.byteLength === 32) {
        this.keyFileHash = ProtectedValue.fromBinary(arrayToBuffer(keyFile));
        return Promise.resolve();
      }
      let keyFileVersion;
      let dataEl;
      try {
        const keyFileStr = bytesToString(arrayToBuffer(keyFile));
        if (/^[a-f\d]{64}$/i.exec(keyFileStr)) {
          const bytes = hexToBytes(keyFileStr);
          this.keyFileHash = ProtectedValue.fromBinary(bytes);
          return Promise.resolve();
        }
        const xml = parse(keyFileStr.trim());
        const metaEl = getChildNode(xml.documentElement, "Meta");
        if (!metaEl) {
          return Promise.reject(
            new KdbxError(ErrorCodes.InvalidArg, "key file without meta")
          );
        }
        const versionEl = getChildNode(metaEl, "Version");
        if (!versionEl?.textContent) {
          return Promise.reject(
            new KdbxError(ErrorCodes.InvalidArg, "key file without version")
          );
        }
        keyFileVersion = +versionEl.textContent.split(".")[0];
        const keyEl = getChildNode(xml.documentElement, "Key");
        if (!keyEl) {
          return Promise.reject(
            new KdbxError(ErrorCodes.InvalidArg, "key file without key")
          );
        }
        dataEl = getChildNode(keyEl, "Data");
        if (!dataEl?.textContent) {
          return Promise.reject(
            new KdbxError(ErrorCodes.InvalidArg, "key file without key data")
          );
        }
      } catch (e) {
        return sha256(keyFile).then((hash) => {
          this.keyFileHash = ProtectedValue.fromBinary(hash);
        });
      }
      switch (keyFileVersion) {
        case 1:
          this.keyFileHash = ProtectedValue.fromBinary(base64ToBytes(dataEl.textContent));
          break;
        case 2: {
          const keyFileData = hexToBytes(dataEl.textContent.replace(/\s+/g, ""));
          const keyFileDataHash = dataEl.getAttribute("Hash");
          return sha256(keyFileData).then((computedHash) => {
            const computedHashStr = bytesToHex(
              new Uint8Array(computedHash).subarray(0, 4)
            ).toUpperCase();
            if (computedHashStr !== keyFileDataHash) {
              throw new KdbxError(
                ErrorCodes.FileCorrupt,
                "key file data hash mismatch"
              );
            }
            this.keyFileHash = ProtectedValue.fromBinary(keyFileData);
          });
        }
        default: {
          return Promise.reject(
            new KdbxError(ErrorCodes.FileCorrupt, "bad keyfile version")
          );
        }
      }
    } else {
      this.keyFileHash = void 0;
    }
    return Promise.resolve();
  }
  setChallengeResponse(challengeResponse) {
    this._challengeResponse = challengeResponse;
    return Promise.resolve();
  }
  getHash(challenge) {
    return this.ready.then(() => {
      return this.getChallengeResponse(challenge).then((chalResp) => {
        const buffers = [];
        if (this.passwordHash) {
          buffers.push(this.passwordHash.getBinary());
        }
        if (this.keyFileHash) {
          buffers.push(this.keyFileHash.getBinary());
        }
        if (chalResp) {
          buffers.push(new Uint8Array(chalResp));
        }
        const totalLength = buffers.reduce((acc, buf) => acc + buf.byteLength, 0);
        const allBytes = new Uint8Array(totalLength);
        let offset = 0;
        for (const buffer of buffers) {
          allBytes.set(buffer, offset);
          zeroBuffer(buffer);
          offset += buffer.length;
        }
        return sha256(arrayToBuffer(allBytes)).then((hash) => {
          zeroBuffer(allBytes);
          return hash;
        });
      });
    });
  }
  getChallengeResponse(challenge) {
    return Promise.resolve().then(() => {
      if (!this._challengeResponse || !challenge) {
        return null;
      }
      return this._challengeResponse(challenge).then((response) => {
        return sha256(arrayToBuffer(response)).then((hash) => {
          zeroBuffer(response);
          return hash;
        });
      });
    });
  }
  static createRandomKeyFile(version = 1) {
    const keyLength = 32;
    const keyBytes = random(keyLength), salt = random(keyLength);
    for (let i2 = 0; i2 < keyLength; i2++) {
      keyBytes[i2] ^= salt[i2];
      keyBytes[i2] ^= Math.random() * 1e3 % 255;
    }
    return _KdbxCredentials.createKeyFileWithHash(keyBytes, version);
  }
  static createKeyFileWithHash(keyBytes, version = 1) {
    const xmlVersion = version === 2 ? "2.0" : "1.00";
    const dataPadding = "        ";
    let makeDataElPromise;
    if (version === 2) {
      const keyDataPadding = dataPadding + "    ";
      makeDataElPromise = sha256(keyBytes).then((computedHash) => {
        const keyHash = bytesToHex(
          new Uint8Array(computedHash).subarray(0, 4)
        ).toUpperCase();
        const keyStr = bytesToHex(keyBytes).toUpperCase();
        let dataElXml = dataPadding + '<Data Hash="' + keyHash + '">\n';
        for (let num = 0; num < 2; num++) {
          const parts = [0, 1, 2, 3].map((ix) => {
            return keyStr.substr(num * 32 + ix * 8, 8);
          });
          dataElXml += keyDataPadding;
          dataElXml += parts.join(" ");
          dataElXml += "\n";
        }
        dataElXml += dataPadding + "</Data>\n";
        return dataElXml;
      });
    } else {
      const dataElXml = dataPadding + "<Data>" + bytesToBase64(keyBytes) + "</Data>\n";
      makeDataElPromise = Promise.resolve(dataElXml);
    }
    return makeDataElPromise.then((dataElXml) => {
      const xml = '<?xml version="1.0" encoding="utf-8"?>\n<KeyFile>\n    <Meta>\n        <Version>' + xmlVersion + "</Version>\n    </Meta>\n    <Key>\n" + dataElXml + "    </Key>\n</KeyFile>";
      return stringToBytes(xml);
    });
  }
};

// node_modules/kdbxweb/lib/utils/var-dictionary.ts
var MaxSupportedVersion = 1;
var DefaultVersion = 256;
var ValueType = /* @__PURE__ */ ((ValueType2) => {
  ValueType2[ValueType2["UInt32"] = 4] = "UInt32";
  ValueType2[ValueType2["UInt64"] = 5] = "UInt64";
  ValueType2[ValueType2["Bool"] = 8] = "Bool";
  ValueType2[ValueType2["Int32"] = 12] = "Int32";
  ValueType2[ValueType2["Int64"] = 13] = "Int64";
  ValueType2[ValueType2["String"] = 24] = "String";
  ValueType2[ValueType2["Bytes"] = 66] = "Bytes";
  return ValueType2;
})(ValueType || {});
var VarDictionary = class _VarDictionary {
  _items = [];
  _map = /* @__PURE__ */ new Map();
  static ValueType = ValueType;
  keys() {
    return this._items.map((item) => item.key);
  }
  get length() {
    return this._items.length;
  }
  get(key) {
    const item = this._map.get(key);
    return item ? item.value : void 0;
  }
  set(key, type, value) {
    let item;
    switch (type) {
      case 4 /* UInt32 */:
        if (typeof value !== "number" || value < 0) {
          throw new KdbxError(ErrorCodes.InvalidArg);
        }
        item = { key, type, value };
        break;
      case 5 /* UInt64 */:
        if (!(value instanceof Int64)) {
          throw new KdbxError(ErrorCodes.InvalidArg);
        }
        item = { key, type, value };
        break;
      case 8 /* Bool */:
        if (typeof value !== "boolean") {
          throw new KdbxError(ErrorCodes.InvalidArg);
        }
        item = { key, type, value };
        break;
      case 12 /* Int32 */:
        if (typeof value !== "number") {
          throw new KdbxError(ErrorCodes.InvalidArg);
        }
        item = { key, type, value };
        break;
      case 13 /* Int64 */:
        if (!(value instanceof Int64)) {
          throw new KdbxError(ErrorCodes.InvalidArg);
        }
        item = { key, type, value };
        break;
      case 24 /* String */:
        if (typeof value !== "string") {
          throw new KdbxError(ErrorCodes.InvalidArg);
        }
        item = { key, type, value };
        break;
      case 66 /* Bytes */:
        if (value instanceof Uint8Array) {
          value = arrayToBuffer(value);
        }
        if (!(value instanceof ArrayBuffer)) {
          throw new KdbxError(ErrorCodes.InvalidArg);
        }
        item = { key, type, value };
        break;
      default:
        throw new KdbxError(ErrorCodes.InvalidArg);
    }
    const existing = this._map.get(key);
    if (existing) {
      const ix = this._items.indexOf(existing);
      this._items.splice(ix, 1, item);
    } else {
      this._items.push(item);
    }
    this._map.set(key, item);
  }
  remove(key) {
    this._items = this._items.filter((item) => {
      return item.key !== key;
    });
    this._map.delete(key);
  }
  static read(stm) {
    const dict = new _VarDictionary();
    dict.readVersion(stm);
    for (let item; item = dict.readItem(stm); ) {
      dict._items.push(item);
      dict._map.set(item.key, item);
    }
    return dict;
  }
  readVersion(stm) {
    stm.getUint8();
    const versionMajor = stm.getUint8();
    if (versionMajor === 0 || versionMajor > MaxSupportedVersion) {
      throw new KdbxError(ErrorCodes.InvalidVersion);
    }
  }
  readItem(stm) {
    const type = stm.getUint8();
    if (!type) {
      return void 0;
    }
    const keyLength = stm.getInt32(true);
    if (keyLength <= 0) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "bad key length");
    }
    const key = bytesToString(stm.readBytes(keyLength));
    const valueLength = stm.getInt32(true);
    if (valueLength < 0) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "bad value length");
    }
    switch (type) {
      case 4 /* UInt32 */: {
        if (valueLength !== 4) {
          throw new KdbxError(ErrorCodes.FileCorrupt, "bad uint32");
        }
        const value = stm.getUint32(true);
        return { key, type, value };
      }
      case 5 /* UInt64 */: {
        if (valueLength !== 8) {
          throw new KdbxError(ErrorCodes.FileCorrupt, "bad uint64");
        }
        const loInt = stm.getUint32(true);
        const hiInt = stm.getUint32(true);
        const value = new Int64(loInt, hiInt);
        return { key, type, value };
      }
      case 8 /* Bool */: {
        if (valueLength !== 1) {
          throw new KdbxError(ErrorCodes.FileCorrupt, "bad bool");
        }
        const value = stm.getUint8() !== 0;
        return { key, type, value };
      }
      case 12 /* Int32 */: {
        if (valueLength !== 4) {
          throw new KdbxError(ErrorCodes.FileCorrupt, "bad int32");
        }
        const value = stm.getInt32(true);
        return { key, type, value };
      }
      case 13 /* Int64 */: {
        if (valueLength !== 8) {
          throw new KdbxError(ErrorCodes.FileCorrupt, "bad int64");
        }
        const loUint = stm.getUint32(true);
        const hiUint = stm.getUint32(true);
        const value = new Int64(loUint, hiUint);
        return { key, type, value };
      }
      case 24 /* String */: {
        const value = bytesToString(stm.readBytes(valueLength));
        return { key, type, value };
      }
      case 66 /* Bytes */: {
        const value = stm.readBytes(valueLength);
        return { key, type, value };
      }
      default:
        throw new KdbxError(ErrorCodes.FileCorrupt, `bad value type: ${type}`);
    }
  }
  write(stm) {
    this.writeVersion(stm);
    for (const item of this._items) {
      this.writeItem(stm, item);
    }
    stm.setUint8(0);
  }
  writeVersion(stm) {
    stm.setUint16(DefaultVersion, true);
  }
  writeItem(stm, item) {
    stm.setUint8(item.type);
    const keyBytes = stringToBytes(item.key);
    stm.setInt32(keyBytes.length, true);
    stm.writeBytes(keyBytes);
    switch (item.type) {
      case 4 /* UInt32 */:
        stm.setInt32(4, true);
        stm.setUint32(item.value, true);
        break;
      case 5 /* UInt64 */:
        stm.setInt32(8, true);
        stm.setUint32(item.value.lo, true);
        stm.setUint32(item.value.hi, true);
        break;
      case 8 /* Bool */:
        stm.setInt32(1, true);
        stm.setUint8(item.value ? 1 : 0);
        break;
      case 12 /* Int32 */:
        stm.setInt32(4, true);
        stm.setInt32(item.value, true);
        break;
      case 13 /* Int64 */:
        stm.setInt32(8, true);
        stm.setUint32(item.value.lo, true);
        stm.setUint32(item.value.hi, true);
        break;
      case 24 /* String */: {
        const strBytes = stringToBytes(item.value);
        stm.setInt32(strBytes.length, true);
        stm.writeBytes(strBytes);
        break;
      }
      case 66 /* Bytes */: {
        const bytesBuffer = arrayToBuffer(item.value);
        stm.setInt32(bytesBuffer.byteLength, true);
        stm.writeBytes(bytesBuffer);
        break;
      }
      default:
        throw new KdbxError(ErrorCodes.Unsupported);
    }
  }
};

// node_modules/kdbxweb/lib/format/kdbx-header.ts
var HeaderFields = [
  { name: "EndOfHeader" },
  { name: "Comment" },
  { name: "CipherID" },
  { name: "CompressionFlags" },
  { name: "MasterSeed" },
  { name: "TransformSeed", ver: [3] },
  { name: "TransformRounds", ver: [3] },
  { name: "EncryptionIV" },
  { name: "ProtectedStreamKey", ver: [3] },
  { name: "StreamStartBytes", ver: [3] },
  { name: "InnerRandomStreamID", ver: [3] },
  { name: "KdfParameters", ver: [4] },
  { name: "PublicCustomData", ver: [4] }
];
var InnerHeaderFields = [
  { name: "EndOfHeader" },
  { name: "InnerRandomStreamID" },
  { name: "InnerRandomStreamKey" },
  { name: "Binary", skipHeader: true }
];
var HeaderConst = {
  DefaultFileVersionMajor: 4,
  MinSupportedVersion: 3,
  MaxSupportedVersion: 4,
  FlagBinaryProtected: 1,
  InnerHeaderBinaryFieldId: 3,
  DefaultKdfAlgo: KdfId.Argon2d,
  DefaultKdfSaltLength: 32,
  DefaultKdfParallelism: 1,
  DefaultKdfIterations: 2,
  DefaultKdfMemory: 1024 * 1024,
  DefaultKdfVersion: 19,
  EndOfHeader: 13675786
};
var DefaultMinorVersions = {
  3: 1,
  4: 0
};
var LastMinorVersions = {
  3: 1,
  4: 1
};
var KdbxHeader = class _KdbxHeader {
  static MaxFileVersion = HeaderConst.MaxSupportedVersion;
  versionMajor = 0;
  versionMinor = 0;
  dataCipherUuid;
  compression;
  masterSeed;
  transformSeed;
  keyEncryptionRounds;
  encryptionIV;
  protectedStreamKey;
  streamStartBytes;
  crsAlgorithm;
  endPos;
  kdfParameters;
  publicCustomData;
  readSignature(stm) {
    if (stm.byteLength < 8) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "not enough data");
    }
    const sig1 = stm.getUint32(true), sig2 = stm.getUint32(true);
    if (!(sig1 === Signatures.FileMagic && sig2 === Signatures.Sig2Kdbx)) {
      throw new KdbxError(ErrorCodes.BadSignature);
    }
  }
  writeSignature(stm) {
    stm.setUint32(Signatures.FileMagic, true);
    stm.setUint32(Signatures.Sig2Kdbx, true);
  }
  readVersion(stm) {
    const versionMinor = stm.getUint16(true);
    const versionMajor = stm.getUint16(true);
    if (versionMajor > HeaderConst.MaxSupportedVersion || versionMajor < HeaderConst.MinSupportedVersion) {
      throw new KdbxError(ErrorCodes.InvalidVersion);
    }
    if (versionMinor > LastMinorVersions[versionMajor]) {
      throw new KdbxError(ErrorCodes.InvalidVersion);
    }
    this.versionMinor = versionMinor;
    this.versionMajor = versionMajor;
  }
  writeVersion(stm) {
    if (!this.versionMajor) {
      throw new KdbxError(ErrorCodes.InvalidState, "version is not set");
    }
    stm.setUint16(this.versionMinor, true);
    stm.setUint16(this.versionMajor, true);
  }
  readCipherID(bytes) {
    if (bytes.byteLength !== 16) {
      throw new KdbxError(ErrorCodes.Unsupported, "cipher");
    }
    this.dataCipherUuid = new KdbxUuid(bytes);
  }
  writeCipherID(stm) {
    if (!this.dataCipherUuid) {
      throw new KdbxError(ErrorCodes.InvalidState, "cipher id is not set");
    }
    this.writeFieldSize(stm, 16);
    stm.writeBytes(this.dataCipherUuid.bytes);
  }
  readCompressionFlags(bytes) {
    const id = new DataView(bytes).getUint32(0, true);
    if (id < 0 || id >= Object.keys(CompressionAlgorithm).length) {
      throw new KdbxError(ErrorCodes.Unsupported, "compression");
    }
    this.compression = id;
  }
  writeCompressionFlags(stm) {
    if (typeof this.compression !== "number") {
      throw new KdbxError(ErrorCodes.InvalidState, "compression is not set");
    }
    this.writeFieldSize(stm, 4);
    stm.setUint32(this.compression, true);
  }
  readMasterSeed(bytes) {
    this.masterSeed = bytes;
  }
  writeMasterSeed(stm) {
    if (!this.masterSeed) {
      throw new KdbxError(ErrorCodes.InvalidState, "master seed is not set");
    }
    this.writeFieldBytes(stm, this.masterSeed);
  }
  readTransformSeed(bytes) {
    this.transformSeed = bytes;
  }
  writeTransformSeed(stm) {
    if (!this.transformSeed) {
      throw new KdbxError(ErrorCodes.InvalidState, "transform seed is not set");
    }
    this.writeFieldBytes(stm, this.transformSeed);
  }
  readTransformRounds(bytes) {
    this.keyEncryptionRounds = new BinaryStream(bytes).getUint64(true);
  }
  writeTransformRounds(stm) {
    if (!this.keyEncryptionRounds) {
      throw new KdbxError(ErrorCodes.InvalidState, "key encryption rounds is not set");
    }
    this.writeFieldSize(stm, 8);
    stm.setUint64(this.keyEncryptionRounds, true);
  }
  readEncryptionIV(bytes) {
    this.encryptionIV = bytes;
  }
  writeEncryptionIV(stm) {
    if (!this.encryptionIV) {
      throw new KdbxError(ErrorCodes.InvalidState, "encryption IV is not set");
    }
    this.writeFieldBytes(stm, this.encryptionIV);
  }
  readProtectedStreamKey(bytes) {
    this.protectedStreamKey = bytes;
  }
  writeProtectedStreamKey(stm) {
    if (!this.protectedStreamKey) {
      throw new KdbxError(ErrorCodes.InvalidState, "protected stream key is not set");
    }
    this.writeFieldBytes(stm, this.protectedStreamKey);
  }
  readStreamStartBytes(bytes) {
    this.streamStartBytes = bytes;
  }
  writeStreamStartBytes(stm) {
    if (!this.streamStartBytes) {
      throw new KdbxError(ErrorCodes.InvalidState, "stream start bytes is not set");
    }
    this.writeFieldBytes(stm, this.streamStartBytes);
  }
  readInnerRandomStreamID(bytes) {
    this.crsAlgorithm = new DataView(bytes).getUint32(0, true);
  }
  writeInnerRandomStreamID(stm) {
    if (!this.crsAlgorithm) {
      throw new KdbxError(ErrorCodes.InvalidState, "CRSAlgorithm is not set");
    }
    this.writeFieldSize(stm, 4);
    stm.setUint32(this.crsAlgorithm, true);
  }
  readInnerRandomStreamKey(bytes) {
    this.protectedStreamKey = bytes;
  }
  writeInnerRandomStreamKey(stm) {
    if (!this.protectedStreamKey) {
      throw new KdbxError(ErrorCodes.InvalidState, "protected stream key is not set");
    }
    this.writeFieldBytes(stm, this.protectedStreamKey);
  }
  readKdfParameters(bytes) {
    this.kdfParameters = VarDictionary.read(new BinaryStream(bytes));
  }
  writeKdfParameters(stm) {
    if (!this.kdfParameters) {
      throw new KdbxError(ErrorCodes.InvalidState, "KDF parameters are not set");
    }
    const innerStream = new BinaryStream();
    this.kdfParameters.write(innerStream);
    this.writeFieldBytes(stm, innerStream.getWrittenBytes());
  }
  readPublicCustomData(bytes) {
    this.publicCustomData = VarDictionary.read(new BinaryStream(bytes));
  }
  hasPublicCustomData() {
    return !!this.publicCustomData;
  }
  writePublicCustomData(stm) {
    if (this.publicCustomData) {
      const innerStream = new BinaryStream();
      this.publicCustomData.write(innerStream);
      this.writeFieldBytes(stm, innerStream.getWrittenBytes());
    }
  }
  readBinary(bytes, ctx) {
    const view = new DataView(bytes);
    const flags = view.getUint8(0);
    const isProtected = flags & HeaderConst.FlagBinaryProtected;
    const binaryData = bytes.slice(1);
    const binary = isProtected ? ProtectedValue.fromBinary(binaryData) : binaryData;
    ctx.kdbx.binaries.addWithNextId(binary);
  }
  writeBinary(stm, ctx) {
    if (this.versionMajor < 4) {
      return;
    }
    const binaries = ctx.kdbx.binaries.getAll();
    for (const binary of binaries) {
      stm.setUint8(HeaderConst.InnerHeaderBinaryFieldId);
      if (binary.value instanceof ProtectedValue) {
        const binaryData = binary.value.getBinary();
        this.writeFieldSize(stm, binaryData.byteLength + 1);
        stm.setUint8(HeaderConst.FlagBinaryProtected);
        stm.writeBytes(binaryData);
        zeroBuffer(binaryData);
      } else {
        this.writeFieldSize(stm, binary.value.byteLength + 1);
        stm.setUint8(0);
        stm.writeBytes(binary.value);
      }
    }
  }
  writeEndOfHeader(stm) {
    this.writeFieldSize(stm, 4);
    stm.setUint32(HeaderConst.EndOfHeader, false);
  }
  readField(stm, fields, ctx) {
    const headerId = stm.getUint8();
    const size = this.readFieldSize(stm);
    const bytes = size > 0 ? stm.readBytes(size) : new ArrayBuffer(0);
    const headerField = fields[headerId];
    switch (headerField.name) {
      case "EndOfHeader":
      case "Comment":
        break;
      case "CipherID":
        this.readCipherID(bytes);
        break;
      case "CompressionFlags":
        this.readCompressionFlags(bytes);
        break;
      case "MasterSeed":
        this.readMasterSeed(bytes);
        break;
      case "TransformSeed":
        this.readTransformSeed(bytes);
        break;
      case "TransformRounds":
        this.readTransformRounds(bytes);
        break;
      case "EncryptionIV":
        this.readEncryptionIV(bytes);
        break;
      case "ProtectedStreamKey":
        this.readProtectedStreamKey(bytes);
        break;
      case "StreamStartBytes":
        this.readStreamStartBytes(bytes);
        break;
      case "InnerRandomStreamID":
        this.readInnerRandomStreamID(bytes);
        break;
      case "KdfParameters":
        this.readKdfParameters(bytes);
        break;
      case "PublicCustomData":
        this.readPublicCustomData(bytes);
        break;
      case "InnerRandomStreamKey":
        this.readInnerRandomStreamKey(bytes);
        break;
      case "Binary":
        this.readBinary(bytes, ctx);
        break;
      default:
        throw new KdbxError(ErrorCodes.InvalidArg, `bad header field: ${headerField.name}`);
    }
    return headerId !== 0;
  }
  writeField(stm, headerId, fields, ctx) {
    const headerField = fields[headerId];
    if (headerField) {
      if (headerField.ver && !headerField.ver.includes(this.versionMajor)) {
        return;
      }
      switch (headerField.name) {
        case "PublicCustomData":
          if (!this.hasPublicCustomData()) {
            return;
          }
          break;
        case "Comment":
          return;
      }
      if (!headerField.skipHeader) {
        stm.setUint8(headerId);
      }
      switch (headerField.name) {
        case "EndOfHeader":
          this.writeEndOfHeader(stm);
          break;
        case "CipherID":
          this.writeCipherID(stm);
          break;
        case "CompressionFlags":
          this.writeCompressionFlags(stm);
          break;
        case "MasterSeed":
          this.writeMasterSeed(stm);
          break;
        case "TransformSeed":
          this.writeTransformSeed(stm);
          break;
        case "TransformRounds":
          this.writeTransformRounds(stm);
          break;
        case "EncryptionIV":
          this.writeEncryptionIV(stm);
          break;
        case "ProtectedStreamKey":
          this.writeProtectedStreamKey(stm);
          break;
        case "StreamStartBytes":
          this.writeStreamStartBytes(stm);
          break;
        case "InnerRandomStreamID":
          this.writeInnerRandomStreamID(stm);
          break;
        case "KdfParameters":
          this.writeKdfParameters(stm);
          break;
        case "PublicCustomData":
          this.writePublicCustomData(stm);
          break;
        case "InnerRandomStreamKey":
          this.writeInnerRandomStreamKey(stm);
          break;
        case "Binary":
          if (!ctx) {
            throw new KdbxError(ErrorCodes.InvalidArg, "context is not set");
          }
          this.writeBinary(stm, ctx);
          break;
        default:
          throw new KdbxError(
            ErrorCodes.InvalidArg,
            `Bad header field: ${headerField.name}`
          );
      }
    }
  }
  readFieldSize(stm) {
    return (this.versionMajor | 0) >= 4 ? stm.getUint32(true) : stm.getUint16(true);
  }
  writeFieldSize(stm, size) {
    if ((this.versionMajor | 0) >= 4) {
      stm.setUint32(size, true);
    } else {
      stm.setUint16(size, true);
    }
  }
  writeFieldBytes(stm, bytes) {
    this.writeFieldSize(stm, bytes.byteLength);
    stm.writeBytes(bytes);
  }
  validate() {
    if (!this.versionMajor || this.versionMinor === void 0) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no version in header");
    }
    if (this.dataCipherUuid === void 0) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no cipher in header");
    }
    if (this.compression === void 0) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no compression in header");
    }
    if (!this.masterSeed) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no master seed in header");
    }
    if (this.versionMajor < 4 && !this.transformSeed) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no transform seed in header");
    }
    if (this.versionMajor < 4 && !this.keyEncryptionRounds) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no key encryption rounds in header");
    }
    if (!this.encryptionIV) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no encryption iv in header");
    }
    if (this.versionMajor < 4 && !this.protectedStreamKey) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no protected stream key in header");
    }
    if (this.versionMajor < 4 && !this.streamStartBytes) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no stream start bytes in header");
    }
    if (this.versionMajor < 4 && !this.crsAlgorithm) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no crs algorithm in header");
    }
    if (this.versionMajor >= 4 && !this.kdfParameters) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no kdf parameters in header");
    }
  }
  validateInner() {
    if (!this.protectedStreamKey) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no protected stream key in header");
    }
    if (!this.crsAlgorithm) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no crs algorithm in header");
    }
  }
  createKdfParameters(algo) {
    if (!algo) {
      algo = HeaderConst.DefaultKdfAlgo;
    }
    switch (algo) {
      case KdfId.Argon2d:
      case KdfId.Argon2id:
        this.kdfParameters = new VarDictionary();
        this.kdfParameters.set("$UUID", 66 /* Bytes */, base64ToBytes(algo));
        this.kdfParameters.set(
          "S",
          66 /* Bytes */,
          random(HeaderConst.DefaultKdfSaltLength)
        );
        this.kdfParameters.set("P", 4 /* UInt32 */, HeaderConst.DefaultKdfParallelism);
        this.kdfParameters.set(
          "I",
          5 /* UInt64 */,
          new Int64(HeaderConst.DefaultKdfIterations)
        );
        this.kdfParameters.set(
          "M",
          5 /* UInt64 */,
          new Int64(HeaderConst.DefaultKdfMemory)
        );
        this.kdfParameters.set("V", 4 /* UInt32 */, HeaderConst.DefaultKdfVersion);
        break;
      case KdfId.Aes:
        this.kdfParameters = new VarDictionary();
        this.kdfParameters.set("$UUID", 66 /* Bytes */, base64ToBytes(KdfId.Aes));
        this.kdfParameters.set(
          "S",
          66 /* Bytes */,
          random(HeaderConst.DefaultKdfSaltLength)
        );
        this.kdfParameters.set(
          "R",
          5 /* UInt64 */,
          new Int64(Defaults.KeyEncryptionRounds)
        );
        break;
      default:
        throw new KdbxError(ErrorCodes.InvalidArg, "bad KDF algo");
    }
  }
  write(stm) {
    this.validate();
    this.writeSignature(stm);
    this.writeVersion(stm);
    for (let id = 1; id < HeaderFields.length; id++) {
      this.writeField(stm, id, HeaderFields);
    }
    this.writeField(stm, 0, HeaderFields);
    this.endPos = stm.pos;
  }
  writeInnerHeader(stm, ctx) {
    this.validateInner();
    for (let id = 1; id < InnerHeaderFields.length; id++) {
      this.writeField(stm, id, InnerHeaderFields, ctx);
    }
    this.writeField(stm, 0, InnerHeaderFields, ctx);
  }
  generateSalts() {
    this.masterSeed = random(32);
    if (this.versionMajor < 4) {
      this.transformSeed = random(32);
      this.streamStartBytes = random(32);
      this.protectedStreamKey = random(32);
      this.encryptionIV = random(16);
    } else {
      this.protectedStreamKey = random(64);
      if (!this.kdfParameters || !this.dataCipherUuid) {
        throw new KdbxError(ErrorCodes.InvalidState, "no kdf params");
      }
      this.kdfParameters.set("S", 66 /* Bytes */, random(32));
      const ivLength = this.dataCipherUuid.toString() === CipherId.ChaCha20 ? 12 : 16;
      this.encryptionIV = random(ivLength);
    }
  }
  setVersion(version) {
    if (version !== 3 && version !== 4) {
      throw new KdbxError(ErrorCodes.InvalidArg, "bad file version");
    }
    this.versionMajor = version;
    this.versionMinor = DefaultMinorVersions[version];
    if (this.versionMajor === 4) {
      if (!this.kdfParameters) {
        this.createKdfParameters();
      }
      this.crsAlgorithm = CrsAlgorithm.ChaCha20;
      this.keyEncryptionRounds = void 0;
    } else {
      this.kdfParameters = void 0;
      this.crsAlgorithm = CrsAlgorithm.Salsa20;
      this.keyEncryptionRounds = Defaults.KeyEncryptionRounds;
    }
  }
  setKdf(kdf) {
    this.createKdfParameters(kdf);
  }
  static read(stm, ctx) {
    const header = new _KdbxHeader();
    header.readSignature(stm);
    header.readVersion(stm);
    while (header.readField(stm, HeaderFields, ctx)) {
    }
    header.endPos = stm.pos;
    header.validate();
    return header;
  }
  readInnerHeader(stm, ctx) {
    while (this.readField(stm, InnerHeaderFields, ctx)) {
    }
    this.validateInner();
  }
  static create() {
    const header = new _KdbxHeader();
    header.versionMajor = HeaderConst.DefaultFileVersionMajor;
    header.versionMinor = DefaultMinorVersions[HeaderConst.DefaultFileVersionMajor];
    header.dataCipherUuid = new KdbxUuid(CipherId.Aes);
    header.compression = CompressionAlgorithm.GZip;
    header.crsAlgorithm = CrsAlgorithm.ChaCha20;
    header.createKdfParameters();
    return header;
  }
};

// node_modules/kdbxweb/lib/format/kdbx-context.ts
var KdbxContext = class {
  kdbx;
  exportXml;
  constructor(opts) {
    this.kdbx = opts.kdbx;
    this.exportXml = !!opts.exportXml;
  }
  setXmlDate(node, dt) {
    const isBinary = this.kdbx.versionMajor >= 4 && !this.exportXml;
    setDate(node, dt, isBinary);
  }
};

// node_modules/kdbxweb/lib/format/kdbx-format.ts
var KdbxFormat = class {
  kdbx;
  ctx;
  preserveXml = false;
  constructor(kdbx) {
    this.kdbx = kdbx;
    this.ctx = new KdbxContext({ kdbx });
  }
  load(data) {
    const stm = new BinaryStream(data);
    return this.kdbx.credentials.ready.then(() => {
      this.kdbx.header = KdbxHeader.read(stm, this.ctx);
      if (this.kdbx.header.versionMajor === 3) {
        return this.loadV3(stm);
      } else if (this.kdbx.header.versionMajor === 4) {
        return this.loadV4(stm);
      } else {
        throw new KdbxError(
          ErrorCodes.InvalidVersion,
          `bad version: ${this.kdbx.versionMajor}`
        );
      }
    });
  }
  loadV3(stm) {
    return this.decryptXmlV3(stm).then((xmlStr) => {
      this.kdbx.xml = parse(xmlStr);
      return this.setProtectedValues().then(() => {
        return this.kdbx.loadFromXml(this.ctx).then(() => {
          return this.checkHeaderHashV3(stm).then(() => {
            this.cleanXml();
            return this.kdbx;
          });
        });
      });
    });
  }
  loadV4(stm) {
    return this.getHeaderHash(stm).then((headerSha) => {
      const expectedHeaderSha = stm.readBytes(headerSha.byteLength);
      if (!arrayBufferEquals(expectedHeaderSha, headerSha)) {
        throw new KdbxError(ErrorCodes.FileCorrupt, "header hash mismatch");
      }
      return this.computeKeysV4().then((keys) => {
        return this.getHeaderHmac(stm, keys.hmacKey).then((headerHmac) => {
          const expectedHeaderHmac = stm.readBytes(headerHmac.byteLength);
          if (!arrayBufferEquals(expectedHeaderHmac, headerHmac)) {
            throw new KdbxError(ErrorCodes.InvalidKey);
          }
          return decrypt2(stm.readBytesToEnd(), keys.hmacKey).then(
            (data) => {
              zeroBuffer(keys.hmacKey);
              return this.decryptData(data, keys.cipherKey).then((data2) => {
                zeroBuffer(keys.cipherKey);
                if (this.kdbx.header.compression === CompressionAlgorithm.GZip) {
                  data2 = arrayToBuffer(gunzipSync(new Uint8Array(data2)));
                }
                stm = new BinaryStream(arrayToBuffer(data2));
                this.kdbx.header.readInnerHeader(stm, this.ctx);
                data2 = stm.readBytesToEnd();
                const xmlStr = bytesToString(data2);
                this.kdbx.xml = parse(xmlStr);
                return this.setProtectedValues().then(() => {
                  return this.kdbx.loadFromXml(this.ctx).then((kdbx) => {
                    this.cleanXml();
                    return kdbx;
                  });
                });
              });
            }
          );
        });
      });
    });
  }
  loadXml(xmlStr) {
    return this.kdbx.credentials.ready.then(() => {
      this.kdbx.header = KdbxHeader.create();
      this.kdbx.xml = parse(xmlStr);
      protectPlainValues(this.kdbx.xml.documentElement);
      return this.kdbx.loadFromXml(this.ctx).then(() => {
        this.cleanXml();
        return this.kdbx;
      });
    });
  }
  save() {
    return this.kdbx.credentials.ready.then(() => {
      const stm = new BinaryStream();
      this.kdbx.header.generateSalts();
      this.kdbx.header.write(stm);
      if (this.kdbx.versionMajor === 3) {
        return this.saveV3(stm);
      } else if (this.kdbx.versionMajor === 4) {
        return this.saveV4(stm);
      } else {
        throw new KdbxError(
          ErrorCodes.InvalidVersion,
          `bad version: ${this.kdbx.versionMajor}`
        );
      }
    });
  }
  saveV3(stm) {
    return this.getHeaderHash(stm).then((headerHash) => {
      this.kdbx.meta.headerHash = headerHash;
      this.kdbx.buildXml(this.ctx);
      return this.getProtectSaltGenerator().then((gen) => {
        if (!this.kdbx.xml) {
          throw new KdbxError(ErrorCodes.InvalidState, "no xml");
        }
        updateProtectedValuesSalt(this.kdbx.xml.documentElement, gen);
        return this.encryptXmlV3().then((data) => {
          this.cleanXml();
          stm.writeBytes(data);
          return stm.getWrittenBytes();
        });
      });
    });
  }
  saveV4(stm) {
    this.kdbx.buildXml(this.ctx);
    return this.getHeaderHash(stm).then((headerSha) => {
      stm.writeBytes(headerSha);
      return this.computeKeysV4().then((keys) => {
        return this.getHeaderHmac(stm, keys.hmacKey).then((headerHmac) => {
          stm.writeBytes(headerHmac);
          return this.getProtectSaltGenerator().then((gen) => {
            if (!this.kdbx.xml) {
              throw new KdbxError(ErrorCodes.InvalidState, "no xml");
            }
            updateProtectedValuesSalt(this.kdbx.xml.documentElement, gen);
            const xml = serialize(this.kdbx.xml);
            const innerHeaderStm = new BinaryStream();
            this.kdbx.header.writeInnerHeader(innerHeaderStm, this.ctx);
            const innerHeaderData = innerHeaderStm.getWrittenBytes();
            const xmlData = arrayToBuffer(stringToBytes(xml));
            let data = new ArrayBuffer(innerHeaderData.byteLength + xmlData.byteLength);
            const dataArr = new Uint8Array(data);
            dataArr.set(new Uint8Array(innerHeaderData));
            dataArr.set(new Uint8Array(xmlData), innerHeaderData.byteLength);
            zeroBuffer(xmlData);
            zeroBuffer(innerHeaderData);
            if (this.kdbx.header.compression === CompressionAlgorithm.GZip) {
              data = arrayToBuffer(gzipSync(new Uint8Array(data)));
            }
            return this.encryptData(arrayToBuffer(data), keys.cipherKey).then(
              (data2) => {
                zeroBuffer(keys.cipherKey);
                return encrypt2(data2, keys.hmacKey).then(
                  (data3) => {
                    this.cleanXml();
                    zeroBuffer(keys.hmacKey);
                    stm.writeBytes(data3);
                    return stm.getWrittenBytes();
                  }
                );
              }
            );
          });
        });
      });
    });
  }
  saveXml(prettyPrint = false) {
    return this.kdbx.credentials.ready.then(() => {
      this.kdbx.header.generateSalts();
      this.ctx.exportXml = true;
      this.kdbx.buildXml(this.ctx);
      if (!this.kdbx.xml) {
        throw new KdbxError(ErrorCodes.InvalidState, "no xml");
      }
      unprotectValues(this.kdbx.xml.documentElement);
      const xml = serialize(this.kdbx.xml, prettyPrint);
      protectUnprotectedValues(this.kdbx.xml.documentElement);
      this.cleanXml();
      return xml;
    });
  }
  decryptXmlV3(stm) {
    const data = stm.readBytesToEnd();
    return this.getMasterKeyV3().then((masterKey) => {
      return this.decryptData(data, masterKey).then((data2) => {
        zeroBuffer(masterKey);
        data2 = this.trimStartBytesV3(data2);
        return decrypt(data2).then((data3) => {
          if (this.kdbx.header.compression === CompressionAlgorithm.GZip) {
            data3 = arrayToBuffer(gunzipSync(new Uint8Array(data3)));
          }
          return bytesToString(data3);
        });
      });
    });
  }
  encryptXmlV3() {
    if (!this.kdbx.xml) {
      throw new KdbxError(ErrorCodes.InvalidState, "no xml");
    }
    const xml = serialize(this.kdbx.xml);
    let data = arrayToBuffer(stringToBytes(xml));
    if (this.kdbx.header.compression === CompressionAlgorithm.GZip) {
      data = arrayToBuffer(gzipSync(new Uint8Array(data)));
    }
    return encrypt(arrayToBuffer(data)).then((data2) => {
      if (!this.kdbx.header.streamStartBytes) {
        throw new KdbxError(ErrorCodes.InvalidState, "no header start bytes");
      }
      const ssb = new Uint8Array(this.kdbx.header.streamStartBytes);
      const newData = new Uint8Array(data2.byteLength + ssb.length);
      newData.set(ssb);
      newData.set(new Uint8Array(data2), ssb.length);
      data2 = newData;
      return this.getMasterKeyV3().then((masterKey) => {
        return this.encryptData(arrayToBuffer(data2), masterKey).then((data3) => {
          zeroBuffer(masterKey);
          return data3;
        });
      });
    });
  }
  getMasterKeyV3() {
    return this.kdbx.credentials.getHash().then((credHash) => {
      if (!this.kdbx.header.transformSeed || !this.kdbx.header.keyEncryptionRounds || !this.kdbx.header.masterSeed) {
        throw new KdbxError(ErrorCodes.FileCorrupt, "no header transform parameters");
      }
      const transformSeed = this.kdbx.header.transformSeed;
      const transformRounds = this.kdbx.header.keyEncryptionRounds;
      const masterSeed = this.kdbx.header.masterSeed;
      return this.kdbx.credentials.getChallengeResponse(masterSeed).then((chalResp) => {
        return encrypt3(
          new Uint8Array(credHash),
          transformSeed,
          transformRounds
        ).then((encKey) => {
          zeroBuffer(credHash);
          return sha256(encKey).then((keyHash) => {
            zeroBuffer(encKey);
            const chalRespLength = chalResp ? chalResp.byteLength : 0;
            const all = new Uint8Array(
              masterSeed.byteLength + keyHash.byteLength + chalRespLength
            );
            all.set(new Uint8Array(masterSeed), 0);
            if (chalResp) {
              all.set(new Uint8Array(chalResp), masterSeed.byteLength);
            }
            all.set(new Uint8Array(keyHash), masterSeed.byteLength + chalRespLength);
            zeroBuffer(keyHash);
            zeroBuffer(masterSeed);
            if (chalResp) {
              zeroBuffer(chalResp);
            }
            return sha256(all.buffer).then((masterKey) => {
              zeroBuffer(all.buffer);
              return masterKey;
            });
          });
        });
      });
    });
  }
  trimStartBytesV3(data) {
    if (!this.kdbx.header.streamStartBytes) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no stream start bytes");
    }
    const ssb = this.kdbx.header.streamStartBytes;
    if (data.byteLength < ssb.byteLength) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "short start bytes");
    }
    if (!arrayBufferEquals(data.slice(0, this.kdbx.header.streamStartBytes.byteLength), ssb)) {
      throw new KdbxError(ErrorCodes.InvalidKey);
    }
    return data.slice(ssb.byteLength);
  }
  setProtectedValues() {
    return this.getProtectSaltGenerator().then((gen) => {
      if (!this.kdbx.xml) {
        throw new KdbxError(ErrorCodes.InvalidState, "no xml");
      }
      setProtectedValues(this.kdbx.xml.documentElement, gen);
    });
  }
  getProtectSaltGenerator() {
    if (!this.kdbx.header.protectedStreamKey || !this.kdbx.header.crsAlgorithm) {
      throw new KdbxError(ErrorCodes.InvalidState, "bad header parameters");
    }
    return ProtectSaltGenerator.create(
      this.kdbx.header.protectedStreamKey,
      this.kdbx.header.crsAlgorithm
    );
  }
  getHeaderHash(stm) {
    if (!this.kdbx.header.endPos) {
      throw new KdbxError(ErrorCodes.InvalidState, "no end pos");
    }
    const src = stm.readBytesNoAdvance(0, this.kdbx.header.endPos);
    return sha256(src);
  }
  getHeaderHmac(stm, key) {
    if (!this.kdbx.header.endPos) {
      throw new KdbxError(ErrorCodes.InvalidState, "no end pos");
    }
    const src = stm.readBytesNoAdvance(0, this.kdbx.header.endPos);
    return getHmacKey(key, new Int64(4294967295, 4294967295)).then(
      (keySha) => {
        return hmacSha256(keySha, src);
      }
    );
  }
  checkHeaderHashV3(stm) {
    if (this.kdbx.meta.headerHash) {
      const metaHash = this.kdbx.meta.headerHash;
      return this.getHeaderHash(stm).then((actualHash) => {
        if (!arrayBufferEquals(metaHash, actualHash)) {
          throw new KdbxError(ErrorCodes.FileCorrupt, "header hash mismatch");
        }
      });
    } else {
      return Promise.resolve();
    }
  }
  computeKeysV4() {
    const masterSeed = this.kdbx.header.masterSeed;
    if (!masterSeed || masterSeed.byteLength !== 32) {
      return Promise.reject(new KdbxError(ErrorCodes.FileCorrupt, "bad master seed"));
    }
    const kdfParams = this.kdbx.header.kdfParameters;
    if (!kdfParams) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no kdf params");
    }
    const kdfSalt = kdfParams.get("S");
    if (!(kdfSalt instanceof ArrayBuffer)) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no salt");
    }
    return this.kdbx.credentials.getHash(kdfSalt).then((credHash) => {
      return encrypt4(credHash, kdfParams).then((encKey) => {
        zeroBuffer(credHash);
        if (!encKey || encKey.byteLength !== 32) {
          return Promise.reject(new KdbxError(ErrorCodes.Unsupported, "bad derived key"));
        }
        const keyWithSeed = new Uint8Array(65);
        keyWithSeed.set(new Uint8Array(masterSeed), 0);
        keyWithSeed.set(new Uint8Array(encKey), masterSeed.byteLength);
        keyWithSeed[64] = 1;
        zeroBuffer(encKey);
        zeroBuffer(masterSeed);
        return Promise.all([
          sha256(keyWithSeed.buffer.slice(0, 64)),
          sha512(keyWithSeed.buffer)
        ]).then((keys) => {
          zeroBuffer(keyWithSeed);
          return { cipherKey: keys[0], hmacKey: keys[1] };
        });
      });
    });
  }
  decryptData(data, cipherKey) {
    const cipherId = this.kdbx.header.dataCipherUuid;
    if (!cipherId) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no cipher id");
    }
    switch (cipherId.toString()) {
      case CipherId.Aes:
        return this.transformDataV4Aes(data, cipherKey, false);
      case CipherId.ChaCha20:
        return this.transformDataV4ChaCha20(data, cipherKey);
      default:
        return Promise.reject(new KdbxError(ErrorCodes.Unsupported, "unsupported cipher"));
    }
  }
  encryptData(data, cipherKey) {
    const cipherId = this.kdbx.header.dataCipherUuid;
    if (!cipherId) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no cipher id");
    }
    switch (cipherId.toString()) {
      case CipherId.Aes:
        return this.transformDataV4Aes(data, cipherKey, true);
      case CipherId.ChaCha20:
        return this.transformDataV4ChaCha20(data, cipherKey);
      default:
        return Promise.reject(new KdbxError(ErrorCodes.Unsupported, "unsupported cipher"));
    }
  }
  transformDataV4Aes(data, cipherKey, encrypt5) {
    const aesCbc = createAesCbc();
    const iv = this.kdbx.header.encryptionIV;
    if (!iv) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no encryption IV");
    }
    return aesCbc.importKey(cipherKey).then(() => {
      return encrypt5 ? aesCbc.encrypt(data, iv) : aesCbc.decrypt(data, iv);
    });
  }
  transformDataV4ChaCha20(data, cipherKey) {
    const iv = this.kdbx.header.encryptionIV;
    if (!iv) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "no encryption IV");
    }
    return chacha20(data, cipherKey, iv);
  }
  cleanXml() {
    if (!this.preserveXml) {
      this.kdbx.xml = void 0;
    }
  }
};

// node_modules/kdbxweb/lib/format/kdbx.ts
var Kdbx = class _Kdbx {
  header = new KdbxHeader();
  credentials = new KdbxCredentials(null);
  meta = new KdbxMeta();
  xml;
  binaries = new KdbxBinaries();
  groups = [];
  deletedObjects = [];
  get versionMajor() {
    return this.header.versionMajor;
  }
  get versionMinor() {
    return this.header.versionMinor;
  }
  /**
   * Creates a new database
   */
  static create(credentials, name) {
    if (!(credentials instanceof KdbxCredentials)) {
      throw new KdbxError(ErrorCodes.InvalidArg, "credentials");
    }
    const kdbx = new _Kdbx();
    kdbx.credentials = credentials;
    kdbx.header = KdbxHeader.create();
    kdbx.meta = KdbxMeta.create();
    kdbx.meta._name = name;
    kdbx.createDefaultGroup();
    kdbx.createRecycleBin();
    kdbx.meta._lastSelectedGroup = kdbx.getDefaultGroup().uuid;
    kdbx.meta._lastTopVisibleGroup = kdbx.getDefaultGroup().uuid;
    return kdbx;
  }
  /**
   * Load a kdbx file
   * If there was an error loading file, throws an exception
   */
  static load(data, credentials, options) {
    if (!(data instanceof ArrayBuffer)) {
      return Promise.reject(new KdbxError(ErrorCodes.InvalidArg, "data"));
    }
    if (!(credentials instanceof KdbxCredentials)) {
      return Promise.reject(new KdbxError(ErrorCodes.InvalidArg, "credentials"));
    }
    const kdbx = new _Kdbx();
    kdbx.credentials = credentials;
    const format = new KdbxFormat(kdbx);
    format.preserveXml = options?.preserveXml || false;
    return format.load(data);
  }
  /**
   * Import database from an xml file
   * If there was an error loading file, throws an exception
   */
  static loadXml(data, credentials) {
    if (typeof data !== "string") {
      return Promise.reject(new KdbxError(ErrorCodes.InvalidArg, "data"));
    }
    if (!(credentials instanceof KdbxCredentials)) {
      return Promise.reject(new KdbxError(ErrorCodes.InvalidArg, "credentials"));
    }
    const kdbx = new _Kdbx();
    kdbx.credentials = credentials;
    const format = new KdbxFormat(kdbx);
    return format.loadXml(data);
  }
  /**
   * Save the db to ArrayBuffer
   */
  save() {
    const format = new KdbxFormat(this);
    return format.save();
  }
  /**
   * Save the db as XML string
   */
  saveXml(prettyPrint = false) {
    const format = new KdbxFormat(this);
    return format.saveXml(prettyPrint);
  }
  /**
   * Creates a default group, if it's not yet created
   */
  createDefaultGroup() {
    if (this.groups.length) {
      return;
    }
    const defaultGroup = KdbxGroup.create(this.meta.name || "");
    defaultGroup.icon = Icons.FolderOpen;
    defaultGroup.expanded = true;
    this.groups.push(defaultGroup);
  }
  /**
   * Creates a recycle bin group, if it's not yet created
   */
  createRecycleBin() {
    this.meta.recycleBinEnabled = true;
    if (this.meta.recycleBinUuid && this.getGroup(this.meta.recycleBinUuid)) {
      return;
    }
    const defGrp = this.getDefaultGroup();
    const recycleBin = KdbxGroup.create(Defaults.RecycleBinName, defGrp);
    recycleBin.icon = Icons.TrashBin;
    recycleBin.enableAutoType = false;
    recycleBin.enableSearching = false;
    this.meta.recycleBinUuid = recycleBin.uuid;
    defGrp.groups.push(recycleBin);
  }
  /**
   * Adds a new group to an existing group
   */
  createGroup(group, name) {
    const subGroup = KdbxGroup.create(name, group);
    group.groups.push(subGroup);
    return subGroup;
  }
  /**
   * Adds a new entry to a group
   */
  createEntry(group) {
    const entry = KdbxEntry.create(this.meta, group);
    group.entries.push(entry);
    return entry;
  }
  /**
   * Gets the default group
   */
  getDefaultGroup() {
    if (!this.groups[0]) {
      throw new KdbxError(ErrorCodes.InvalidState, "empty default group");
    }
    return this.groups[0];
  }
  /**
   * Get a group by uuid, returns undefined if it's not found
   */
  getGroup(uuid, parentGroup) {
    const groups = parentGroup ? parentGroup.groups : this.groups;
    for (const group of groups) {
      if (group.uuid.equals(uuid)) {
        return group;
      }
      const res = this.getGroup(uuid, group);
      if (res) {
        return res;
      }
    }
  }
  /**
   * Move an object from one group to another
   * @param object - object to be moved
   * @param toGroup - target parent group
   * @param atIndex - index in target group (by default, insert to the end of the group)
   */
  move(object, toGroup, atIndex) {
    const containerProp = object instanceof KdbxGroup ? "groups" : "entries";
    const fromContainer = object.parentGroup?.[containerProp];
    const ix = fromContainer?.indexOf(object);
    if (typeof ix !== "number" || ix < 0) {
      return;
    }
    fromContainer.splice(ix, 1);
    if (toGroup) {
      const toContainer = toGroup[containerProp];
      if (typeof atIndex === "number" && atIndex >= 0) {
        toContainer.splice(atIndex, 0, object);
      } else {
        toContainer.push(object);
      }
    } else {
      const now = /* @__PURE__ */ new Date();
      if (object instanceof KdbxGroup) {
        for (const item of object.allGroupsAndEntries()) {
          const uuid = item.uuid;
          this.addDeletedObject(uuid, now);
        }
      } else {
        if (object.uuid) {
          this.addDeletedObject(object.uuid, now);
        }
      }
    }
    object.previousParentGroup = object.parentGroup?.uuid;
    object.parentGroup = toGroup ?? void 0;
    object.times.locationChanged = /* @__PURE__ */ new Date();
  }
  /**
   * Adds a so-called deleted object, this is used to keep track of objects during merging
   * @param uuid - object uuid
   * @param dt - deletion date
   */
  addDeletedObject(uuid, dt) {
    const deletedObject = new KdbxDeletedObject();
    deletedObject.uuid = uuid;
    deletedObject.deletionTime = dt;
    this.deletedObjects.push(deletedObject);
  }
  /**
   * Delete an entry or a group
   * Depending on settings, removes either to trash, or completely
   */
  remove(object) {
    let toGroup = void 0;
    if (this.meta.recycleBinEnabled && this.meta.recycleBinUuid) {
      this.createRecycleBin();
      toGroup = this.getGroup(this.meta.recycleBinUuid);
    }
    this.move(object, toGroup);
  }
  /**
   * Creates a binary in the db and returns an object that can be put to entry.binaries
   */
  createBinary(value) {
    return this.binaries.add(value);
  }
  /**
   * Import an entry from another file
   * It's up to caller to decide what should happen to the original entry in the source file
   * Returns the new entry
   * @param entry - entry to be imported
   * @param group - target parent group
   * @param file - the source file containing the group
   */
  importEntry(entry, group, file) {
    const newEntry = new KdbxEntry();
    const uuid = KdbxUuid.random();
    newEntry.copyFrom(entry);
    newEntry.uuid = uuid;
    for (const historyEntry of entry.history) {
      const newHistoryEntry = new KdbxEntry();
      newHistoryEntry.copyFrom(historyEntry);
      newHistoryEntry.uuid = uuid;
      newEntry.history.push(newHistoryEntry);
    }
    const binaries = /* @__PURE__ */ new Map();
    const customIcons = /* @__PURE__ */ new Set();
    for (const e of newEntry.history.concat(newEntry)) {
      if (e.customIcon) {
        customIcons.add(e.customIcon.id);
      }
      for (const binary of e.binaries.values()) {
        if (KdbxBinaries.isKdbxBinaryWithHash(binary)) {
          binaries.set(binary.hash, binary);
        }
      }
    }
    for (const binary of binaries.values()) {
      const fileBinary = file.binaries.getValueByHash(binary.hash);
      if (fileBinary && !this.binaries.getValueByHash(binary.hash)) {
        this.binaries.addWithHash(binary);
      }
    }
    for (const customIconId of customIcons) {
      const customIcon = file.meta.customIcons.get(customIconId);
      if (customIcon) {
        this.meta.customIcons.set(customIconId, customIcon);
      }
    }
    group.entries.push(newEntry);
    newEntry.parentGroup = group;
    newEntry.times.update();
    return newEntry;
  }
  /**
   * Perform database cleanup
   * @param settings.historyRules - remove extra history, it it doesn't match defined rules, e.g. records number
   * @param settings.customIcons - remove unused custom icons
   * @param settings.binaries - remove unused binaries
   */
  cleanup(settings) {
    const now = /* @__PURE__ */ new Date();
    const historyMaxItems = settings?.historyRules && typeof this.meta.historyMaxItems === "number" && this.meta.historyMaxItems >= 0 ? this.meta.historyMaxItems : Infinity;
    const usedCustomIcons = /* @__PURE__ */ new Set();
    const usedBinaries = /* @__PURE__ */ new Set();
    const processEntry = (entry) => {
      if (entry.customIcon) {
        usedCustomIcons.add(entry.customIcon.id);
      }
      for (const binary of entry.binaries.values()) {
        if (KdbxBinaries.isKdbxBinaryWithHash(binary)) {
          usedBinaries.add(binary.hash);
        }
      }
    };
    for (const item of this.getDefaultGroup().allGroupsAndEntries()) {
      if (item instanceof KdbxEntry) {
        if (item.history.length > historyMaxItems) {
          item.removeHistory(0, item.history.length - historyMaxItems);
        }
        processEntry(item);
        if (item.history) {
          for (const historyEntry of item.history) {
            processEntry(historyEntry);
          }
        }
      } else {
        if (item.customIcon) {
          usedCustomIcons.add(item.customIcon.id);
        }
      }
    }
    if (settings?.customIcons) {
      for (const customIcon of this.meta.customIcons.keys()) {
        if (!usedCustomIcons.has(customIcon)) {
          const uuid = new KdbxUuid(customIcon);
          this.addDeletedObject(uuid, now);
          this.meta.customIcons.delete(customIcon);
        }
      }
    }
    if (settings?.binaries) {
      for (const binary of this.binaries.getAllWithHashes()) {
        if (!usedBinaries.has(binary.hash)) {
          this.binaries.deleteWithHash(binary.hash);
        }
      }
    }
  }
  /**
   * Merge the db with another db
   * Some parts of the remote DB are copied by reference, so it should NOT be modified after merge
   * Suggested use case:
   * - open the local db
   * - get a remote db somehow and open in
   * - merge the remote db into the local db: local.merge(remote)
   * - close the remote db
   * @param remote - database to merge in
   */
  merge(remote) {
    const root = this.getDefaultGroup();
    const remoteRoot = remote.getDefaultGroup();
    if (!root || !remoteRoot) {
      throw new KdbxError(ErrorCodes.MergeError, "no default group");
    }
    if (!root.uuid.equals(remoteRoot.uuid)) {
      throw new KdbxError(ErrorCodes.MergeError, "default group is different");
    }
    const objectMap = this.getObjectMap();
    for (const rem of remote.deletedObjects) {
      if (rem.uuid && rem.deletionTime && !objectMap.deleted.has(rem.uuid.id)) {
        this.deletedObjects.push(rem);
        objectMap.deleted.set(rem.uuid.id, rem.deletionTime);
      }
    }
    for (const remoteBinary of remote.binaries.getAllWithHashes()) {
      if (!this.binaries.getValueByHash(remoteBinary.hash)) {
        this.binaries.addWithHash(remoteBinary);
      }
    }
    const remoteObjectMap = remote.getObjectMap();
    objectMap.remoteEntries = remoteObjectMap.entries;
    objectMap.remoteGroups = remoteObjectMap.groups;
    this.meta.merge(remote.meta, objectMap);
    root.merge(objectMap);
    this.cleanup({ historyRules: true, customIcons: true, binaries: true });
  }
  /**
   * Gets editing state tombstones (for successful merge)
   * The replica must save this state with the db, assign in on opening the db,
   * and call removeLocalEditState on successful upstream push.
   * This state is JSON serializable.
   */
  getLocalEditState() {
    const editingState = {
      entries: {}
    };
    for (const entry of this.getDefaultGroup().allEntries()) {
      if (entry._editState && entry.uuid && editingState.entries) {
        editingState.entries[entry.uuid.id] = entry._editState;
      }
    }
    if (this.meta._editState) {
      editingState.meta = this.meta._editState;
    }
    return editingState;
  }
  /**
   * Sets editing state tombstones returned previously by getLocalEditState
   * The replica must call this method on opening the db to the state returned previously on getLocalEditState.
   * @param editingState - result of getLocalEditState invoked before on saving the db
   */
  setLocalEditState(editingState) {
    for (const entry of this.getDefaultGroup().allEntries()) {
      if (editingState.entries?.[entry.uuid.id]) {
        entry._editState = editingState.entries[entry.uuid.id];
      }
    }
    if (editingState.meta) {
      this.meta._editState = editingState.meta;
    }
  }
  /**
   * Removes editing state tombstones
   * Immediately after successful upstream push the replica must:
   * - call this method
   * - discard any previous state obtained by getLocalEditState call before
   */
  removeLocalEditState() {
    for (const entry of this.getDefaultGroup().allEntries()) {
      entry._editState = void 0;
    }
    this.meta._editState = void 0;
  }
  /**
   * Upgrade the file to latest version
   */
  upgrade() {
    this.setVersion(KdbxHeader.MaxFileVersion);
  }
  /**
   * Set the file version to a specified number
   */
  setVersion(version) {
    this.meta.headerHash = void 0;
    this.meta.settingsChanged = /* @__PURE__ */ new Date();
    this.header.setVersion(version);
  }
  /**
   * Set file key derivation function
   * @param kdf - KDF id, from KdfId
   */
  setKdf(kdf) {
    this.meta.headerHash = void 0;
    this.meta.settingsChanged = /* @__PURE__ */ new Date();
    this.header.setKdf(kdf);
  }
  getObjectMap() {
    const objectMap = {
      entries: /* @__PURE__ */ new Map(),
      groups: /* @__PURE__ */ new Map(),
      remoteEntries: /* @__PURE__ */ new Map(),
      remoteGroups: /* @__PURE__ */ new Map(),
      deleted: /* @__PURE__ */ new Map()
    };
    for (const item of this.getDefaultGroup().allGroupsAndEntries()) {
      if (objectMap.entries.has(item.uuid.id)) {
        throw new KdbxError(ErrorCodes.MergeError, `duplicate: ${item.uuid}`);
      }
      if (item instanceof KdbxEntry) {
        objectMap.entries.set(item.uuid.id, item);
      } else {
        objectMap.groups.set(item.uuid.id, item);
      }
    }
    for (const deletedObject of this.deletedObjects) {
      if (deletedObject.uuid && deletedObject.deletionTime) {
        objectMap.deleted.set(deletedObject.uuid.id, deletedObject.deletionTime);
      }
    }
    return objectMap;
  }
  loadFromXml(ctx) {
    if (!this.xml) {
      throw new KdbxError(ErrorCodes.InvalidState, "xml is not set");
    }
    const doc = this.xml.documentElement;
    if (doc.tagName !== Elem.DocNode) {
      throw new KdbxError(ErrorCodes.FileCorrupt, "bad xml root");
    }
    this.parseMeta(ctx);
    return this.binaries.computeHashes().then(() => {
      this.parseRoot(ctx);
      return this;
    });
  }
  parseMeta(ctx) {
    if (!this.xml) {
      throw new KdbxError(ErrorCodes.InvalidState, "xml is not set");
    }
    const node = getChildNode(
      this.xml.documentElement,
      Elem.Meta,
      "no meta node"
    );
    this.meta = KdbxMeta.read(node, ctx);
  }
  parseRoot(ctx) {
    if (!this.xml) {
      throw new KdbxError(ErrorCodes.InvalidState, "xml is not set");
    }
    this.groups = [];
    this.deletedObjects = [];
    const node = getChildNode(
      this.xml.documentElement,
      Elem.Root,
      "no root node"
    );
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      switch (childNode.tagName) {
        case Elem.Group:
          this.readGroup(childNode, ctx);
          break;
        case Elem.DeletedObjects:
          this.readDeletedObjects(childNode);
          break;
      }
    }
  }
  readDeletedObjects(node) {
    for (let i2 = 0, cn = node.childNodes, len = cn.length; i2 < len; i2++) {
      const childNode = cn[i2];
      switch (childNode.tagName) {
        case Elem.DeletedObject:
          this.deletedObjects.push(KdbxDeletedObject.read(childNode));
          break;
      }
    }
  }
  readGroup(node, ctx) {
    this.groups.push(KdbxGroup.read(node, ctx));
  }
  buildXml(ctx) {
    const xml = create(Elem.DocNode);
    this.meta.write(xml.documentElement, ctx);
    const rootNode = addChildNode(xml.documentElement, Elem.Root);
    for (const g of this.groups) {
      g.write(rootNode, ctx);
    }
    const delObjNode = addChildNode(rootNode, Elem.DeletedObjects);
    for (const d of this.deletedObjects) {
      d.write(delObjNode, ctx);
    }
    this.xml = xml;
  }
  versionIsAtLeast(major, minor) {
    return this.versionMajor > major || this.versionMajor === major && this.versionMinor >= minor;
  }
};

// entry.ts
var entry_default = lib_exports;
export {
  BinaryStream,
  byte_utils_exports as ByteUtils,
  ChaCha20,
  consts_exports as Consts,
  KdbxCredentials as Credentials,
  crypto_engine_exports as CryptoEngine,
  hashed_block_transform_exports as HashedBlockTransform,
  hmac_block_transform_exports as HmacBlockTransform,
  Int64,
  Kdbx,
  KdbxBinaries,
  KdbxContext,
  KdbxCredentials,
  KdbxCustomData,
  KdbxDeletedObject,
  KdbxEntry,
  KdbxError,
  KdbxFormat,
  KdbxGroup,
  KdbxHeader,
  KdbxMeta,
  KdbxTimes,
  KdbxUuid,
  key_encryptor_aes_exports as KeyEncryptorAes,
  key_encryptor_kdf_exports as KeyEncryptorKdf,
  ProtectSaltGenerator,
  ProtectedValue,
  Salsa20,
  VarDictionary,
  xml_names_exports as XmlNames,
  xml_utils_exports as XmlUtils,
  entry_default as default
};
