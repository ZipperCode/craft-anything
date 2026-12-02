// SPDX-License-Identifier: MIT
// jnitrace-engine v1.1.1 (Copyright (c) 2019 chame1eon)
// Upstream: https://github.com/chame1eon/jnitrace-engine
// gitHead: 463aab6ffdaf868a73490745979229174f9ee2bf
// npm tarball SHA1: 3549f6246c7bb41a8aa1f263672a04ac1b43d6b9
"use strict";
var __commonJS = (cb, mod) => () => (mod || cb((mod = { exports: {} }).exports, mod), mod.exports);

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/utils/config_builder.js
var require_config_builder = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.ConfigBuilder = undefined;
  var config_1 = require_config();

  class ConfigBuilder {
    constructor() {
      this._libraries = ["*"];
      this._backtrace = "accurate";
      this._includeExports = [];
      this._excludeExports = [];
      this._env = true;
      this._vm = true;
    }
    set libraries(libraries) {
      this._libraries = libraries;
    }
    get libraries() {
      return this._libraries;
    }
    set backtrace(backtrace) {
      if (["fuzzy", "accurate", "none"].includes(backtrace)) {
        this._backtrace = backtrace;
      } else {
        throw new Error("Backtracer value must be one of the following, [fuzzy, accurate, none].");
      }
    }
    get backtrace() {
      return this._backtrace;
    }
    set includeExports(exports3) {
      this._includeExports = exports3;
    }
    get includeExports() {
      return this._includeExports;
    }
    set excludeExports(exports3) {
      this._excludeExports = exports3;
    }
    get excludeExports() {
      return this._excludeExports;
    }
    set env(env) {
      this._env = env;
    }
    get env() {
      return this._env;
    }
    set vm(vm) {
      this._vm = vm;
    }
    get vm() {
      return this._vm;
    }
    build() {
      return config_1.Config.getInstance(this);
    }
  }
  exports2.ConfigBuilder = ConfigBuilder;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/utils/config.js
var require_config = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.Config = undefined;
  var config_builder_1 = require_config_builder();

  class Config {
    constructor(builder) {
      this._libraries = builder.libraries;
      this._backtrace = builder.backtrace;
      this._includeExport = builder.includeExports;
      this._excludeExport = builder.excludeExports;
      this._env = builder.env;
      this._vm = builder.vm;
      this._hostInitialised = false;
    }
    get libraries() {
      return this._libraries;
    }
    get backtrace() {
      return this._backtrace;
    }
    get includeExport() {
      return this._includeExport;
    }
    get excludeExport() {
      return this._excludeExport;
    }
    get env() {
      return this._env;
    }
    get vm() {
      return this._vm;
    }
    static initialised() {
      if (Config.instance === undefined) {
        return false;
      } else {
        return Config.instance._hostInitialised;
      }
    }
    static getInstance(builder) {
      if (builder !== undefined) {
        Config.instance = new Config(builder);
        Config.instance._hostInitialised = true;
      } else if (Config.instance === undefined) {
        Config.instance = new Config(new config_builder_1.ConfigBuilder);
      }
      return Config.instance;
    }
  }
  exports2.Config = Config;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/internal/jni_callback_manager.js
var require_jni_callback_manager = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JNICallbackManager = undefined;
  var __1 = require_dist();
  var __2 = require_dist();

  class JNICallbackManager {
    constructor() {
      this.callbacks = new Map;
    }
    addCallback(method, callback) {
      if (!this.callbacks.has(method)) {
        this.callbacks.set(method, callback);
        return new __1.JNIInvocationListener(this.callbacks, method);
      } else {
        throw new Error("Callback already exists for " + method + " please detach first.");
      }
    }
    doBeforeCallback(method, ctx, args) {
      if (this.callbacks.has(method)) {
        const cb = this.callbacks.get(method);
        if (cb?.onEnter !== undefined) {
          cb.onEnter.call(ctx, args);
        }
      }
    }
    doAfterCallback(method, ctx, retval) {
      if (this.callbacks.has(method)) {
        const cb = this.callbacks.get(method);
        if (cb?.onLeave !== undefined) {
          const wrappedRet = new __2.JNINativeReturnValue(retval);
          cb.onLeave.call(ctx, wrappedRet);
          if (wrappedRet.get() !== retval) {
            retval = wrappedRet.get();
          }
        }
      }
      return retval;
    }
    clear() {
      this.callbacks.clear();
    }
  }
  exports2.JNICallbackManager = JNICallbackManager;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/jni/jni_method.js
var require_jni_method = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JNIMethod = undefined;

  class JNIMethod {
    constructor(name, args, ret) {
      this.name = name;
      this.args = args;
      this.ret = ret;
    }
  }
  exports2.JNIMethod = JNIMethod;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/utils/types.js
var require_types = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.Types = undefined;
  var ARRAY_TYPE_INDEX = 1;
  var TYPE_SIZE_64_BIT = 8;
  var TYPE_SIZE_CHAR = 1;
  var Types = {
    isComplexObjectType(type) {
      const JOBJECT = [
        "jobject",
        "jclass",
        "jweak"
      ];
      return JOBJECT.includes(type);
    },
    sizeOf(type) {
      if (type === "double" || type === "float" || type === "int64") {
        return TYPE_SIZE_64_BIT;
      } else if (type === "char") {
        return TYPE_SIZE_CHAR;
      } else {
        return Process.pointerSize;
      }
    },
    convertNativeJTypeToFridaType(jtype) {
      if (jtype.endsWith("*")) {
        return "pointer";
      }
      if (jtype === "va_list") {
        return "pointer";
      }
      if (jtype === "jmethodID") {
        return "pointer";
      }
      if (jtype === "jfieldID") {
        return "pointer";
      }
      if (jtype === "va_list") {
        return "va_list";
      }
      if (jtype === "jweak") {
        jtype = "jobject";
      }
      if (jtype === "jthrowable") {
        jtype = "jobject";
      }
      if (jtype.includes("Array")) {
        jtype = "jarray";
      }
      if (jtype === "jarray") {
        jtype = "jobject";
      }
      if (jtype === "jstring") {
        jtype = "jobject";
      }
      if (jtype === "jclass") {
        jtype = "jobject";
      }
      if (jtype === "jobject") {
        return "pointer";
      }
      if (jtype === "jsize") {
        jtype = "jint";
      }
      if (jtype === "jdouble") {
        return "double";
      }
      if (jtype === "jfloat") {
        return "float";
      }
      if (jtype === "jchar") {
        return "uint16";
      }
      if (jtype === "jboolean") {
        return "char";
      }
      if (jtype === "jlong") {
        return "int64";
      }
      if (jtype === "jint") {
        return "int";
      }
      if (jtype === "jshort") {
        return "int16";
      }
      if (jtype === "jbyte") {
        return "char";
      }
      return jtype;
    },
    convertJTypeToNativeJType(jtype) {
      let result = "";
      let isArray = false;
      if (jtype.startsWith("[")) {
        isArray = true;
        jtype = jtype.substring(ARRAY_TYPE_INDEX);
      }
      if (jtype === "B") {
        result += "jbyte";
      } else if (jtype === "S") {
        result += "jshort";
      } else if (jtype === "I") {
        result += "jint";
      } else if (jtype === "J") {
        result += "jlong";
      } else if (jtype === "F") {
        result += "jfloat";
      } else if (jtype === "D") {
        result += "jdouble";
      } else if (jtype === "C") {
        result += "jchar";
      } else if (jtype === "Z") {
        result += "jboolean";
      } else if (jtype.startsWith("L")) {
        if (jtype === "Ljava/lang/String;") {
          result += "jstring";
        } else if (jtype === "Ljava/lang/Class;") {
          result += "jclass";
        } else {
          result += "jobject";
        }
      }
      if (isArray) {
        if (result === "jstring") {
          result = "jobject";
        }
        result += "Array";
      }
      return result;
    }
  };
  exports2.Types = Types;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/utils/java_method.js
var require_java_method = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JavaMethod = undefined;
  var types_1 = require_types();
  var SEMI_COLON_OFFSET = 1;

  class JavaMethod {
    constructor(signature) {
      const primitiveTypes = ["B", "S", "I", "J", "F", "D", "C", "Z", "V"];
      let isArray = false;
      let isRet = false;
      const jParamTypes = [];
      let jRetType = "unknown";
      for (var i = 0;i < signature.length; i++) {
        if (signature.charAt(i) === "(") {
          continue;
        }
        if (signature.charAt(i) === ")") {
          isRet = true;
          continue;
        }
        if (signature.charAt(i) === "[") {
          isArray = true;
          continue;
        }
        let jtype = "unknown";
        if (primitiveTypes.includes(signature.charAt(i))) {
          jtype = signature.charAt(i);
        } else if (signature.charAt(i) === "L") {
          var end = signature.indexOf(";", i) + SEMI_COLON_OFFSET;
          jtype = signature.substring(i, end);
          i = end - SEMI_COLON_OFFSET;
        }
        if (isArray) {
          jtype = "[" + jtype;
        }
        if (!isRet) {
          jParamTypes.push(jtype);
        } else {
          jRetType = jtype;
        }
        isArray = false;
      }
      this._ = signature;
      this._params = jParamTypes;
      this._ret = jRetType;
    }
    get params() {
      return this._params;
    }
    get nativeParams() {
      const nativeParams = [];
      this._params.forEach((p) => {
        const nativeJType = types_1.Types.convertJTypeToNativeJType(p);
        nativeParams.push(nativeJType);
      });
      return nativeParams;
    }
    get fridaParams() {
      const fridaParams = [];
      this._params.forEach((p) => {
        const nativeJType = types_1.Types.convertJTypeToNativeJType(p);
        const fridaType = types_1.Types.convertNativeJTypeToFridaType(nativeJType);
        fridaParams.push(fridaType);
      });
      return fridaParams;
    }
    get ret() {
      return this._ret;
    }
    get fridaRet() {
      const jTypeRet = types_1.Types.convertJTypeToNativeJType(this._ret);
      return types_1.Types.convertNativeJTypeToFridaType(jTypeRet);
    }
  }
  exports2.JavaMethod = JavaMethod;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/data/jni_env.json
var require_jni_env = __commonJS(function(exports2, module2) {
  module2.exports = [
    {
      name: "reserved0",
      args: [],
      ret: "void"
    },
    {
      name: "reserved1",
      args: [],
      ret: "void"
    },
    {
      name: "reserved2",
      args: [],
      ret: "void"
    },
    {
      name: "reserved3",
      args: [],
      ret: "void"
    },
    {
      name: "GetVersion",
      args: [
        "JNIEnv*"
      ],
      ret: "jint"
    },
    {
      name: "DefineClass",
      args: [
        "JNIEnv*",
        "char*",
        "jobject",
        "jbyte*",
        "jsize"
      ],
      ret: "jclass"
    },
    {
      name: "FindClass",
      args: [
        "JNIEnv*",
        "char*"
      ],
      ret: "jclass"
    },
    {
      name: "FromReflectedMethod",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "jmethodID"
    },
    {
      name: "FromReflectedField",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "jfieldID"
    },
    {
      name: "ToReflectedMethod",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jboolean"
      ],
      ret: "jobject"
    },
    {
      name: "GetSuperclass",
      args: [
        "JNIEnv*",
        "jclass"
      ],
      ret: "jclass"
    },
    {
      name: "IsAssignableFrom",
      args: [
        "JNIEnv*",
        "jclass",
        "jclass"
      ],
      ret: "jboolean"
    },
    {
      name: "ToReflectedField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID",
        "jboolean"
      ],
      ret: "jobject"
    },
    {
      name: "Throw",
      args: [
        "JNIEnv*",
        "jthrowable"
      ],
      ret: "jint"
    },
    {
      name: "ThrowNew",
      args: [
        "JNIEnv*",
        "jclass",
        "char*"
      ],
      ret: "jint"
    },
    {
      name: "ExceptionOccurred",
      args: [
        "JNIEnv*"
      ],
      ret: "jthrowable"
    },
    {
      name: "ExceptionDescribe",
      args: [
        "JNIEnv*"
      ],
      ret: "void"
    },
    {
      name: "ExceptionClear",
      args: [
        "JNIEnv*"
      ],
      ret: "void"
    },
    {
      name: "FatalError",
      args: [
        "JNIEnv*",
        "char*"
      ],
      ret: "void"
    },
    {
      name: "PushLocalFrame",
      args: [
        "JNIEnv*",
        "jint"
      ],
      ret: "jint"
    },
    {
      name: "PopLocalFrame",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "jobject"
    },
    {
      name: "NewGlobalRef",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "jobject"
    },
    {
      name: "DeleteGlobalRef",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "void"
    },
    {
      name: "DeleteLocalRef",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "void"
    },
    {
      name: "IsSameObject",
      args: [
        "JNIEnv*",
        "jobject",
        "jobject"
      ],
      ret: "jboolean"
    },
    {
      name: "NewLocalRef",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "jobject"
    },
    {
      name: "EnsureLocalCapacity",
      args: [
        "JNIEnv*",
        "jint"
      ],
      ret: "jint"
    },
    {
      name: "AllocObject",
      args: [
        "JNIEnv*",
        "jclass"
      ],
      ret: "jobject"
    },
    {
      name: "NewObject",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jobject"
    },
    {
      name: "NewObjectV",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jobject"
    },
    {
      name: "NewObjectA",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jobject"
    },
    {
      name: "GetObjectClass",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "jclass"
    },
    {
      name: "IsInstanceOf",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass"
      ],
      ret: "jboolean"
    },
    {
      name: "GetMethodID",
      args: [
        "JNIEnv*",
        "jclass",
        "char*",
        "char*"
      ],
      ret: "jmethodID"
    },
    {
      name: "CallObjectMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "..."
      ],
      ret: "jobject"
    },
    {
      name: "CallObjectMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "va_list"
      ],
      ret: "jobject"
    },
    {
      name: "CallObjectMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jobject"
    },
    {
      name: "CallBooleanMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "..."
      ],
      ret: "jboolean"
    },
    {
      name: "CallBooleanMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "va_list"
      ],
      ret: "jboolean"
    },
    {
      name: "CallBooleanMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jboolean"
    },
    {
      name: "CallByteMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "..."
      ],
      ret: "jbyte"
    },
    {
      name: "CallByteMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "va_list"
      ],
      ret: "jbyte"
    },
    {
      name: "CallByteMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jbyte"
    },
    {
      name: "CallCharMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "..."
      ],
      ret: "jchar"
    },
    {
      name: "CallCharMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "va_list"
      ],
      ret: "jchar"
    },
    {
      name: "CallCharMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jchar"
    },
    {
      name: "CallShortMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "..."
      ],
      ret: "jshort"
    },
    {
      name: "CallShortMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "va_list"
      ],
      ret: "jshort"
    },
    {
      name: "CallShortMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jshort"
    },
    {
      name: "CallIntMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "..."
      ],
      ret: "jint"
    },
    {
      name: "CallIntMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "va_list"
      ],
      ret: "jint"
    },
    {
      name: "CallIntMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jint"
    },
    {
      name: "CallLongMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "..."
      ],
      ret: "jlong"
    },
    {
      name: "CallLongMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "va_list"
      ],
      ret: "jlong"
    },
    {
      name: "CallLongMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jlong"
    },
    {
      name: "CallFloatMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "..."
      ],
      ret: "jfloat"
    },
    {
      name: "CallFloatMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "va_list"
      ],
      ret: "jfloat"
    },
    {
      name: "CallFloatMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jfloat"
    },
    {
      name: "CallDoubleMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "..."
      ],
      ret: "jdouble"
    },
    {
      name: "CallDoubleMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "va_list"
      ],
      ret: "jdouble"
    },
    {
      name: "CallDoubleMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jdouble"
    },
    {
      name: "CallVoidMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "..."
      ],
      ret: "void"
    },
    {
      name: "CallVoidMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "va_list"
      ],
      ret: "void"
    },
    {
      name: "CallVoidMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jmethodID",
        "jvalue*"
      ],
      ret: "void"
    },
    {
      name: "CallNonvirtualObjectMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jobject"
    },
    {
      name: "CallNonvirtualObjectMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jobject"
    },
    {
      name: "CallNonvirtualObjectMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jobject"
    },
    {
      name: "CallNonvirtualBooleanMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jboolean"
    },
    {
      name: "CallNonvirtualBooleanMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jboolean"
    },
    {
      name: "CallNonvirtualBooleanMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jboolean"
    },
    {
      name: "CallNonvirtualByteMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jbyte"
    },
    {
      name: "CallNonvirtualByteMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jbyte"
    },
    {
      name: "CallNonvirtualByteMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jbyte"
    },
    {
      name: "CallNonvirtualCharMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jchar"
    },
    {
      name: "CallNonvirtualCharMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jchar"
    },
    {
      name: "CallNonvirtualCharMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jchar"
    },
    {
      name: "CallNonvirtualShortMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jshort"
    },
    {
      name: "CallNonvirtualShortMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jshort"
    },
    {
      name: "CallNonvirtualShortMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jshort"
    },
    {
      name: "CallNonvirtualIntMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jint"
    },
    {
      name: "CallNonvirtualIntMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jint"
    },
    {
      name: "CallNonvirtualIntMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jint"
    },
    {
      name: "CallNonvirtualLongMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jlong"
    },
    {
      name: "CallNonvirtualLongMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jlong"
    },
    {
      name: "CallNonvirtualLongMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jlong"
    },
    {
      name: "CallNonvirtualFloatMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jfloat"
    },
    {
      name: "CallNonvirtualFloatMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jfloat"
    },
    {
      name: "CallNonvirtualFloatMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jfloat"
    },
    {
      name: "CallNonvirtualDoubleMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jdouble"
    },
    {
      name: "CallNonvirtualDoubleMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jdouble"
    },
    {
      name: "CallNonvirtualDoubleMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jdouble"
    },
    {
      name: "CallNonvirtualVoidMethod",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "void"
    },
    {
      name: "CallNonvirtualVoidMethodV",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "void"
    },
    {
      name: "CallNonvirtualVoidMethodA",
      args: [
        "JNIEnv*",
        "jobject",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "void"
    },
    {
      name: "GetFieldID",
      args: [
        "JNIEnv*",
        "jclass",
        "char*",
        "char*"
      ],
      ret: "jfieldID"
    },
    {
      name: "GetObjectField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID"
      ],
      ret: "jobject"
    },
    {
      name: "GetBooleanField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID"
      ],
      ret: "jboolean"
    },
    {
      name: "GetByteField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID"
      ],
      ret: "jbyte"
    },
    {
      name: "GetCharField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID"
      ],
      ret: "jchar"
    },
    {
      name: "GetShortField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID"
      ],
      ret: "jshort"
    },
    {
      name: "GetIntField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID"
      ],
      ret: "jint"
    },
    {
      name: "GetLongField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID"
      ],
      ret: "jlong"
    },
    {
      name: "GetFloatField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID"
      ],
      ret: "jfloat"
    },
    {
      name: "GetDoubleField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID"
      ],
      ret: "jdouble"
    },
    {
      name: "SetObjectField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID",
        "jobject"
      ],
      ret: "void"
    },
    {
      name: "SetBooleanField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID",
        "jboolean"
      ],
      ret: "void"
    },
    {
      name: "SetByteField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID",
        "jbyte"
      ],
      ret: "void"
    },
    {
      name: "SetCharField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID",
        "jchar"
      ],
      ret: "void"
    },
    {
      name: "SetShortField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID",
        "jshort"
      ],
      ret: "void"
    },
    {
      name: "SetIntField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID",
        "jint"
      ],
      ret: "void"
    },
    {
      name: "SetLongField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID",
        "jlong"
      ],
      ret: "void"
    },
    {
      name: "SetFloatField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID",
        "jfloat"
      ],
      ret: "void"
    },
    {
      name: "SetDoubleField",
      args: [
        "JNIEnv*",
        "jobject",
        "jfieldID",
        "jdouble"
      ],
      ret: "void"
    },
    {
      name: "GetStaticMethodID",
      args: [
        "JNIEnv*",
        "jclass",
        "char*",
        "char*"
      ],
      ret: "jmethodID"
    },
    {
      name: "CallStaticObjectMethod",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jobject"
    },
    {
      name: "CallStaticObjectMethodV",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jobject"
    },
    {
      name: "CallStaticObjectMethodA",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jobject"
    },
    {
      name: "CallStaticBooleanMethod",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jboolean"
    },
    {
      name: "CallStaticBooleanMethodV",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jboolean"
    },
    {
      name: "CallStaticBooleanMethodA",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jboolean"
    },
    {
      name: "CallStaticByteMethod",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jbyte"
    },
    {
      name: "CallStaticByteMethodV",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jbyte"
    },
    {
      name: "CallStaticByteMethodA",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jbyte"
    },
    {
      name: "CallStaticCharMethod",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jchar"
    },
    {
      name: "CallStaticCharMethodV",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jchar"
    },
    {
      name: "CallStaticCharMethodA",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jchar"
    },
    {
      name: "CallStaticShortMethod",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jshort"
    },
    {
      name: "CallStaticShortMethodV",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jshort"
    },
    {
      name: "CallStaticShortMethodA",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jshort"
    },
    {
      name: "CallStaticIntMethod",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jint"
    },
    {
      name: "CallStaticIntMethodV",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jint"
    },
    {
      name: "CallStaticIntMethodA",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jint"
    },
    {
      name: "CallStaticLongMethod",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jlong"
    },
    {
      name: "CallStaticLongMethodV",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jlong"
    },
    {
      name: "CallStaticLongMethodA",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jlong"
    },
    {
      name: "CallStaticFloatMethod",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jfloat"
    },
    {
      name: "CallStaticFloatMethodV",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jfloat"
    },
    {
      name: "CallStaticFloatMethodA",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jfloat"
    },
    {
      name: "CallStaticDoubleMethod",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "jdouble"
    },
    {
      name: "CallStaticDoubleMethodV",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "jdouble"
    },
    {
      name: "CallStaticDoubleMethodA",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "jdouble"
    },
    {
      name: "CallStaticVoidMethod",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "..."
      ],
      ret: "void"
    },
    {
      name: "CallStaticVoidMethodV",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "va_list"
      ],
      ret: "void"
    },
    {
      name: "CallStaticVoidMethodA",
      args: [
        "JNIEnv*",
        "jclass",
        "jmethodID",
        "jvalue*"
      ],
      ret: "void"
    },
    {
      name: "GetStaticFieldID",
      args: [
        "JNIEnv*",
        "jclass",
        "char*",
        "char*"
      ],
      ret: "jfieldID"
    },
    {
      name: "GetStaticObjectField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID"
      ],
      ret: "jobject"
    },
    {
      name: "GetStaticBooleanField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID"
      ],
      ret: "jboolean"
    },
    {
      name: "GetStaticByteField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID"
      ],
      ret: "jbyte"
    },
    {
      name: "GetStaticCharField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID"
      ],
      ret: "jchar"
    },
    {
      name: "GetStaticShortField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID"
      ],
      ret: "jshort"
    },
    {
      name: "GetStaticIntField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID"
      ],
      ret: "jint"
    },
    {
      name: "GetStaticLongField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID"
      ],
      ret: "jlong"
    },
    {
      name: "GetStaticFloatField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID"
      ],
      ret: "jfloat"
    },
    {
      name: "GetStaticDoubleField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID"
      ],
      ret: "jdouble"
    },
    {
      name: "SetStaticObjectField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID",
        "jobject"
      ],
      ret: "void"
    },
    {
      name: "SetStaticBooleanField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID",
        "jboolean"
      ],
      ret: "void"
    },
    {
      name: "SetStaticByteField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID",
        "jbyte"
      ],
      ret: "void"
    },
    {
      name: "SetStaticCharField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID",
        "jchar"
      ],
      ret: "void"
    },
    {
      name: "SetStaticShortField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID",
        "jshort"
      ],
      ret: "void"
    },
    {
      name: "SetStaticIntField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID",
        "jint"
      ],
      ret: "void"
    },
    {
      name: "SetStaticLongField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID",
        "jlong"
      ],
      ret: "void"
    },
    {
      name: "SetStaticFloatField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID",
        "jfloat"
      ],
      ret: "void"
    },
    {
      name: "SetStaticDoubleField",
      args: [
        "JNIEnv*",
        "jclass",
        "jfieldID",
        "jdouble"
      ],
      ret: "void"
    },
    {
      name: "NewString",
      args: [
        "JNIEnv*",
        "jchar*",
        "jsize"
      ],
      ret: "jstring"
    },
    {
      name: "GetStringLength",
      args: [
        "JNIEnv*",
        "jstring"
      ],
      ret: "jsize"
    },
    {
      name: "GetStringChars",
      args: [
        "JNIEnv*",
        "jstring",
        "jboolean*"
      ],
      ret: "jchar*"
    },
    {
      name: "ReleaseStringChars",
      args: [
        "JNIEnv*",
        "jstring",
        "jchar*"
      ],
      ret: "void"
    },
    {
      name: "NewStringUTF",
      args: [
        "JNIEnv*",
        "char*"
      ],
      ret: "jstring"
    },
    {
      name: "GetStringUTFLength",
      args: [
        "JNIEnv*",
        "jstring"
      ],
      ret: "jsize"
    },
    {
      name: "GetStringUTFChars",
      args: [
        "JNIEnv*",
        "jstring",
        "jboolean*"
      ],
      ret: "char*"
    },
    {
      name: "ReleaseStringUTFChars",
      args: [
        "JNIEnv*",
        "jstring",
        "char*"
      ],
      ret: "void"
    },
    {
      name: "GetArrayLength",
      args: [
        "JNIEnv*",
        "jarray"
      ],
      ret: "jsize"
    },
    {
      name: "NewObjectArray",
      args: [
        "JNIEnv*",
        "jsize",
        "jclass",
        "jobject"
      ],
      ret: "jobjectArray"
    },
    {
      name: "GetObjectArrayElement",
      args: [
        "JNIEnv*",
        "jobjectArray",
        "jsize"
      ],
      ret: "jobject"
    },
    {
      name: "SetObjectArrayElement",
      args: [
        "JNIEnv*",
        "jobjectArray",
        "jsize",
        "jobject"
      ],
      ret: "void"
    },
    {
      name: "NewBooleanArray",
      args: [
        "JNIEnv*",
        "jsize"
      ],
      ret: "jbooleanArray"
    },
    {
      name: "NewByteArray",
      args: [
        "JNIEnv*",
        "jsize"
      ],
      ret: "jbyteArray"
    },
    {
      name: "NewCharArray",
      args: [
        "JNIEnv*",
        "jsize"
      ],
      ret: "jcharArray"
    },
    {
      name: "NewShortArray",
      args: [
        "JNIEnv*",
        "jsize"
      ],
      ret: "jshortArray"
    },
    {
      name: "NewIntArray",
      args: [
        "JNIEnv*",
        "jsize"
      ],
      ret: "jintArray"
    },
    {
      name: "NewLongArray",
      args: [
        "JNIEnv*",
        "jsize"
      ],
      ret: "jlongArray"
    },
    {
      name: "NewFloatArray",
      args: [
        "JNIEnv*",
        "jsize"
      ],
      ret: "jfloatArray"
    },
    {
      name: "NewDoubleArray",
      args: [
        "JNIEnv*",
        "jsize"
      ],
      ret: "jdoubleArray"
    },
    {
      name: "GetBooleanArrayElements",
      args: [
        "JNIEnv*",
        "jbooleanArray",
        "jboolean*"
      ],
      ret: "jboolean*"
    },
    {
      name: "GetByteArrayElements",
      args: [
        "JNIEnv*",
        "jbyteArray",
        "jboolean*"
      ],
      ret: "jbyte*"
    },
    {
      name: "GetCharArrayElements",
      args: [
        "JNIEnv*",
        "jcharArray",
        "jboolean*"
      ],
      ret: "jchar*"
    },
    {
      name: "GetShortArrayElements",
      args: [
        "JNIEnv*",
        "jshortArray",
        "jboolean*"
      ],
      ret: "jshort*"
    },
    {
      name: "GetIntArrayElements",
      args: [
        "JNIEnv*",
        "jintArray",
        "jboolean*"
      ],
      ret: "jint*"
    },
    {
      name: "GetLongArrayElements",
      args: [
        "JNIEnv*",
        "jlongArray",
        "jboolean*"
      ],
      ret: "jlong*"
    },
    {
      name: "GetFloatArrayElements",
      args: [
        "JNIEnv*",
        "jfloatArray",
        "jboolean*"
      ],
      ret: "jfloat*"
    },
    {
      name: "GetDoubleArrayElements",
      args: [
        "JNIEnv*",
        "jdoubleArray",
        "jboolean*"
      ],
      ret: "jdouble*"
    },
    {
      name: "ReleaseBooleanArrayElements",
      args: [
        "JNIEnv*",
        "jbooleanArray",
        "jboolean*",
        "jint"
      ],
      ret: "void"
    },
    {
      name: "ReleaseByteArrayElements",
      args: [
        "JNIEnv*",
        "jbyteArray",
        "jbyte*",
        "jint"
      ],
      ret: "void"
    },
    {
      name: "ReleaseCharArrayElements",
      args: [
        "JNIEnv*",
        "jcharArray",
        "jchar*",
        "jint"
      ],
      ret: "void"
    },
    {
      name: "ReleaseShortArrayElements",
      args: [
        "JNIEnv*",
        "jshortArray",
        "jshort*",
        "jint"
      ],
      ret: "void"
    },
    {
      name: "ReleaseIntArrayElements",
      args: [
        "JNIEnv*",
        "jintArray",
        "jint*",
        "jint"
      ],
      ret: "void"
    },
    {
      name: "ReleaseLongArrayElements",
      args: [
        "JNIEnv*",
        "jlongArray",
        "jlong*",
        "jint"
      ],
      ret: "void"
    },
    {
      name: "ReleaseFloatArrayElements",
      args: [
        "JNIEnv*",
        "jfloatArray",
        "jfloat*",
        "jint"
      ],
      ret: "void"
    },
    {
      name: "ReleaseDoubleArrayElements",
      args: [
        "JNIEnv*",
        "jdoubleArray",
        "jdouble*",
        "jint"
      ],
      ret: "void"
    },
    {
      name: "GetBooleanArrayRegion",
      args: [
        "JNIEnv*",
        "jbooleanArray",
        "jsize",
        "jsize",
        "jboolean*"
      ],
      ret: "void"
    },
    {
      name: "GetByteArrayRegion",
      args: [
        "JNIEnv*",
        "jbyteArray",
        "jsize",
        "jsize",
        "jbyte*"
      ],
      ret: "void"
    },
    {
      name: "GetCharArrayRegion",
      args: [
        "JNIEnv*",
        "jcharArray",
        "jsize",
        "jsize",
        "jchar*"
      ],
      ret: "void"
    },
    {
      name: "GetShortArrayRegion",
      args: [
        "JNIEnv*",
        "jshortArray",
        "jsize",
        "jsize",
        "jshort*"
      ],
      ret: "void"
    },
    {
      name: "GetIntArrayRegion",
      args: [
        "JNIEnv*",
        "jintArray",
        "jsize",
        "jsize",
        "jint*"
      ],
      ret: "void"
    },
    {
      name: "GetLongArrayRegion",
      args: [
        "JNIEnv*",
        "jlongArray",
        "jsize",
        "jsize",
        "jlong*"
      ],
      ret: "void"
    },
    {
      name: "GetFloatArrayRegion",
      args: [
        "JNIEnv*",
        "jfloatArray",
        "jsize",
        "jsize",
        "jfloat*"
      ],
      ret: "void"
    },
    {
      name: "GetDoubleArrayRegion",
      args: [
        "JNIEnv*",
        "jdoubleArray",
        "jsize",
        "jsize",
        "jdouble*"
      ],
      ret: "void"
    },
    {
      name: "SetBooleanArrayRegion",
      args: [
        "JNIEnv*",
        "jbooleanArray",
        "jsize",
        "jsize",
        "jboolean*"
      ],
      ret: "void"
    },
    {
      name: "SetByteArrayRegion",
      args: [
        "JNIEnv*",
        "jbyteArray",
        "jsize",
        "jsize",
        "jbyte*"
      ],
      ret: "void"
    },
    {
      name: "SetCharArrayRegion",
      args: [
        "JNIEnv*",
        "jcharArray",
        "jsize",
        "jsize",
        "jchar*"
      ],
      ret: "void"
    },
    {
      name: "SetShortArrayRegion",
      args: [
        "JNIEnv*",
        "jshortArray",
        "jsize",
        "jsize",
        "jshort*"
      ],
      ret: "void"
    },
    {
      name: "SetIntArrayRegion",
      args: [
        "JNIEnv*",
        "jintArray",
        "jsize",
        "jsize",
        "jint*"
      ],
      ret: "void"
    },
    {
      name: "SetLongArrayRegion",
      args: [
        "JNIEnv*",
        "jlongArray",
        "jsize",
        "jsize",
        "jlong*"
      ],
      ret: "void"
    },
    {
      name: "SetFloatArrayRegion",
      args: [
        "JNIEnv*",
        "jfloatArray",
        "jsize",
        "jsize",
        "jfloat*"
      ],
      ret: "void"
    },
    {
      name: "SetDoubleArrayRegion",
      args: [
        "JNIEnv*",
        "jdoubleArray",
        "jsize",
        "jsize",
        "jdouble*"
      ],
      ret: "void"
    },
    {
      name: "RegisterNatives",
      args: [
        "JNIEnv*",
        "jclass",
        "JNINativeMethod*",
        "jint"
      ],
      ret: "jint"
    },
    {
      name: "UnregisterNatives",
      args: [
        "JNIEnv*",
        "jclass"
      ],
      ret: "jint"
    },
    {
      name: "MonitorEnter",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "jint"
    },
    {
      name: "MonitorExit",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "jint"
    },
    {
      name: "GetJavaVM",
      args: [
        "JNIEnv*",
        "JavaVM**"
      ],
      ret: "jint"
    },
    {
      name: "GetStringRegion",
      args: [
        "JNIEnv*",
        "jstring",
        "jsize",
        "jsize",
        "jchar*"
      ],
      ret: "void"
    },
    {
      name: "GetStringUTFRegion",
      args: [
        "JNIEnv*",
        "jstring",
        "jsize",
        "jsize",
        "char*"
      ],
      ret: "void"
    },
    {
      name: "GetPrimitiveArrayCritical",
      args: [
        "JNIEnv*",
        "jarray",
        "jboolean*"
      ],
      ret: "void"
    },
    {
      name: "ReleasePrimitiveArrayCritical",
      args: [
        "JNIEnv*",
        "jarray",
        "void*",
        "jint"
      ],
      ret: "void"
    },
    {
      name: "GetStringCritical",
      args: [
        "JNIEnv*",
        "jstring",
        "jboolean*"
      ],
      ret: "jchar"
    },
    {
      name: "ReleaseStringCritical",
      args: [
        "JNIEnv*",
        "jstring",
        "jchar*"
      ],
      ret: "void"
    },
    {
      name: "NewWeakGlobalRef",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "jweak"
    },
    {
      name: "DeleteWeakGlobalRef",
      args: [
        "JNIEnv*",
        "jweak"
      ],
      ret: "void"
    },
    {
      name: "ExceptionCheck",
      args: [
        "JNIEnv*"
      ],
      ret: "jboolean"
    },
    {
      name: "NewDirectByteBuffer",
      args: [
        "JNIEnv*",
        "void*",
        "jlong"
      ],
      ret: "jobject"
    },
    {
      name: "GetDirectBufferAddress",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "void"
    },
    {
      name: "GetDirectBufferCapacity",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "jlong"
    },
    {
      name: "GetObjectRefType",
      args: [
        "JNIEnv*",
        "jobject"
      ],
      ret: "jobjectRefType"
    }
  ];
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/data/java_vm.json
var require_java_vm = __commonJS(function(exports2, module2) {
  module2.exports = [
    {
      name: "reserved0",
      args: [],
      ret: "void"
    },
    {
      name: "reserved1",
      args: [],
      ret: "void"
    },
    {
      name: "reserved2",
      args: [],
      ret: "void"
    },
    {
      name: "DestroyJavaVM",
      args: [
        "JavaVM*"
      ],
      ret: "jint"
    },
    {
      name: "AttachCurrentThread",
      args: [
        "JavaVM*",
        "void**",
        "void*"
      ],
      ret: "jint"
    },
    {
      name: "DetachCurrentThread",
      args: [
        "JavaVM*"
      ],
      ret: "jint"
    },
    {
      name: "GetEnv",
      args: [
        "JavaVM*",
        "void**",
        "jint"
      ],
      ret: "jint"
    },
    {
      name: "AttachCurrentThreadAsDaemon",
      args: [
        "JavaVM*",
        "void**",
        "void*"
      ],
      ret: "jint"
    }
  ];
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/utils/reference_manager.js
var require_reference_manager = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.ReferenceManager = undefined;

  class ReferenceManager {
    constructor() {
      this.references = new Map;
    }
    add(ref) {
      this.references.set(ref.toString(), ref);
    }
    release(ref) {
      if (this.references.has(ref.toString())) {
        this.references.delete(ref.toString());
      }
    }
  }
  exports2.ReferenceManager = ReferenceManager;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/jni/jni_env_interceptor.js
var require_jni_env_interceptor = __commonJS(function(exports2) {
  var __importDefault = exports2 && exports2.__importDefault || function(mod) {
    return mod && mod.__esModule ? mod : { default: mod };
  };
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JNIEnvInterceptor = undefined;
  var jni_env_json_1 = __importDefault(require_jni_env());
  var types_1 = require_types();
  var java_method_1 = require_java_method();
  var config_1 = require_config();
  var TYPE_NAME_START = 0;
  var TYPE_NAME_END = -1;
  var COPY_ARRAY_INDEX = 0;
  var JNI_ENV_INDEX = 0;

  class JNIEnvInterceptor {
    constructor(references, threads, callbackManager) {
      this.references = references;
      this.threads = threads;
      this.callbackManager = callbackManager;
      this.javaVMInterceptor = null;
      this.shadowJNIEnv = NULL;
      this.methods = new Map;
      this.fastMethodLookup = new Map;
      this.vaArgsBacktraces = new Map;
    }
    isInitialised() {
      return !this.shadowJNIEnv.equals(NULL);
    }
    get() {
      return this.shadowJNIEnv;
    }
    create() {
      const END_INDEX = 1;
      const threadId = Process.getCurrentThreadId();
      const jniEnv = this.threads.getJNIEnv(threadId);
      const jniEnvOffset = 4;
      const jniEnvLength = 232;
      const newJNIEnvStruct = Memory.alloc(Process.pointerSize * jniEnvLength);
      this.references.add(newJNIEnvStruct);
      const newJNIEnv = Memory.alloc(Process.pointerSize);
      newJNIEnv.writePointer(newJNIEnvStruct);
      this.references.add(newJNIEnv);
      for (let i = jniEnvOffset;i < jniEnvLength; i++) {
        const method = jni_env_json_1.default[i];
        const offset = i * Process.pointerSize;
        const jniEnvStruct = jniEnv.readPointer();
        const methodAddr = jniEnvStruct.add(offset).readPointer();
        if (method.args[method.args.length - END_INDEX] === "...") {
          if (Process.platform === "darwin") {
            newJNIEnvStruct.add(offset).writePointer(methodAddr);
            continue;
          }
          const callback = this.createJNIVarArgIntercept(i, methodAddr);
          const trampoline = this.createStubFunction();
          this.references.add(trampoline);
          Interceptor.replace(trampoline, callback);
          newJNIEnvStruct.add(offset).writePointer(trampoline);
        } else {
          const callback = this.createJNIIntercept(i, methodAddr);
          const trampoline = this.createStubFunction();
          this.references.add(trampoline);
          Interceptor.replace(trampoline, callback);
          newJNIEnvStruct.add(offset).writePointer(trampoline);
        }
      }
      this.shadowJNIEnv = newJNIEnv;
      return newJNIEnv;
    }
    setJavaVMInterceptor(javaVMInterceptor) {
      this.javaVMInterceptor = javaVMInterceptor;
    }
    createStubFunction() {
      return new NativeCallback(() => {}, "void", []);
    }
    createJNIVarArgIntercept(id, methodPtr) {
      const self = this;
      const method = jni_env_json_1.default[id];
      const text = Memory.alloc(Process.pageSize);
      const data = Memory.alloc(Process.pageSize);
      this.references.add(text);
      this.references.add(data);
      const vaArgsCallback = this.createJNIVarArgInitialCallback(method, methodPtr);
      this.references.add(vaArgsCallback);
      self.buildVaArgParserShellcode(text, data, vaArgsCallback);
      const config = config_1.Config.getInstance();
      try {
        Interceptor.attach(text, function() {
          let backtraceType = Backtracer.ACCURATE;
          if (config.backtrace === "fuzzy") {
            backtraceType = config.backtrace;
          }
          self.vaArgsBacktraces.set(this.threadId, Thread.backtrace(this.context, backtraceType));
        });
      } catch (e) {}
      return text;
    }
    addJavaArgsForJNIIntercept(method, args) {
      const LAST_INDEX = -1;
      const FIRST_INDEX = 0;
      const METHOD_ID_INDEX = 2;
      const NON_VIRTUAL_METHOD_ID_INDEX = 3;
      let methodIndex = METHOD_ID_INDEX;
      if (method.name.includes("Nonvirtual")) {
        methodIndex = NON_VIRTUAL_METHOD_ID_INDEX;
      }
      const lastParamType = method.args.slice(LAST_INDEX)[FIRST_INDEX];
      if (!["va_list", "jvalue*"].includes(lastParamType)) {
        return args.slice(COPY_ARRAY_INDEX);
      }
      const clonedArgs = args.slice(COPY_ARRAY_INDEX);
      const midPtr = args[methodIndex];
      if (!this.methods.has(midPtr.toString())) {
        send({
          type: "error",
          message: "Failed to find corresponding method ID " + 'for method "' + method.name + '" call.'
        });
        return args.slice(COPY_ARRAY_INDEX);
      }
      const javaMethod = this.methods.get(midPtr.toString());
      const nativeJTypes = javaMethod.nativeParams;
      const readPtr = args.slice(LAST_INDEX)[FIRST_INDEX];
      if (lastParamType === "va_list") {
        this.setUpVaListArgExtract(readPtr);
      }
      const UNION_SIZE = 8;
      for (let i = 0;i < nativeJTypes.length; i++) {
        const type = types_1.Types.convertNativeJTypeToFridaType(nativeJTypes[i]);
        let val = undefined;
        if (lastParamType === "va_list") {
          const currentPtr = this.extractVaListArgValue(javaMethod, i);
          val = this.readValue(currentPtr, type, true);
        } else {
          val = this.readValue(readPtr.add(UNION_SIZE * i), type);
        }
        clonedArgs.push(val);
      }
      if (lastParamType === "va_list") {
        this.resetVaListArgExtract();
      }
      return clonedArgs;
    }
    handleGetMethodResult(args, ret) {
      const SIG_INDEX = 3;
      const signature = args[SIG_INDEX].readCString();
      if (signature !== null) {
        const methodSig = new java_method_1.JavaMethod(signature);
        this.methods.set(ret.toString(), methodSig);
      }
    }
    handleGetJavaVM(args, ret) {
      if (this.javaVMInterceptor !== null) {
        const JNI_OK = 0;
        const JAVA_VM_INDEX = 1;
        if (ret === JNI_OK) {
          const javaVMPtr = args[JAVA_VM_INDEX];
          this.threads.setJavaVM(javaVMPtr.readPointer());
          let javaVM = undefined;
          if (!this.javaVMInterceptor.isInitialised()) {
            javaVM = this.javaVMInterceptor.create();
          } else {
            javaVM = this.javaVMInterceptor.get();
          }
          javaVMPtr.writePointer(javaVM);
        }
      }
    }
    handleRegisterNatives(args) {
      const METHOD_INDEX = 2;
      const SIZE_INDEX = 3;
      const JNI_METHOD_SIZE = 3;
      const self = this;
      const methods = args[METHOD_INDEX];
      const size = args[SIZE_INDEX];
      for (let i = 0;i < size * JNI_METHOD_SIZE; i += JNI_METHOD_SIZE) {
        const methodsPtr = methods;
        const namePtr = methodsPtr.add(i * Process.pointerSize).readPointer();
        const name = namePtr.readCString();
        const sigOffset = 1;
        const sigPtr = methodsPtr.add((i + sigOffset) * Process.pointerSize).readPointer();
        const sig = sigPtr.readCString();
        const addrOffset = 2;
        const addr = methodsPtr.add((i + addrOffset) * Process.pointerSize).readPointer();
        if (name === null || sig === null) {
          continue;
        }
        Interceptor.attach(addr, {
          onEnter(args) {
            const check = name + sig;
            const config = config_1.Config.getInstance();
            const EMPTY_ARRAY_LEN = 0;
            if (config.includeExport.length > EMPTY_ARRAY_LEN) {
              const included = config.includeExport.filter((i) => check.includes(i));
              if (included.length === EMPTY_ARRAY_LEN) {
                return;
              }
            }
            if (config.excludeExport.length > EMPTY_ARRAY_LEN) {
              const excluded = config.excludeExport.filter((e) => check.includes(e));
              if (excluded.length > EMPTY_ARRAY_LEN) {
                return;
              }
            }
            if (!self.threads.hasJNIEnv(this.threadId)) {
              self.threads.setJNIEnv(this.threadId, args[JNI_ENV_INDEX]);
            }
            args[JNI_ENV_INDEX] = self.shadowJNIEnv;
          }
        });
      }
    }
    handleJNIInterceptResult(method, args, ret) {
      const name = method.name;
      if (["GetMethodID", "GetStaticMethodID"].includes(name)) {
        this.handleGetMethodResult(args, ret);
      } else if (method.name === "GetJavaVM") {
        this.handleGetJavaVM(args, ret);
      } else if (method.name === "RegisterNatives") {
        this.handleRegisterNatives(args);
      }
    }
    createJNIIntercept(id, methodPtr) {
      const self = this;
      const METHOD_ID_INDEX = 2;
      const method = jni_env_json_1.default[id];
      const config = config_1.Config.getInstance();
      const paramTypes = method.args.map((t) => types_1.Types.convertNativeJTypeToFridaType(t));
      const retType = types_1.Types.convertNativeJTypeToFridaType(method.ret);
      const nativeFunction = new NativeFunction(methodPtr, retType, paramTypes);
      const nativeCallback = new NativeCallback(function() {
        const threadId = this.threadId;
        const jniEnv = self.threads.getJNIEnv(threadId);
        const args = [].slice.call(arguments);
        args[JNI_ENV_INDEX] = jniEnv;
        const clonedArgs = self.addJavaArgsForJNIIntercept(method, args);
        const ctx = {
          jniAddress: methodPtr,
          threadId,
          methodDef: method
        };
        if (config.backtrace === "accurate") {
          ctx.backtrace = Thread.backtrace(this.context, Backtracer.ACCURATE);
        } else if (config.backtrace === "fuzzy") {
          ctx.backtrace = Thread.backtrace(this.context, Backtracer.FUZZY);
        }
        if (args.length !== clonedArgs.length) {
          const key = args[METHOD_ID_INDEX].toString();
          ctx.javaMethod = self.methods.get(key);
        }
        self.callbackManager.doBeforeCallback(method.name, ctx, clonedArgs);
        let ret = nativeFunction.apply(null, args);
        ret = self.callbackManager.doAfterCallback(method.name, ctx, ret);
        self.handleJNIInterceptResult(method, args, ret);
        return ret;
      }, retType, paramTypes);
      this.references.add(nativeCallback);
      return nativeCallback;
    }
    createJNIVarArgMainCallback(method, methodPtr, initialparamTypes, mainParamTypes, retType) {
      const self = this;
      const mainCallback = new NativeCallback(function() {
        const METHOD_ID_INDEX = 2;
        const threadId = this.threadId;
        const args = [].slice.call(arguments);
        const jniEnv = self.threads.getJNIEnv(threadId);
        const key = args[METHOD_ID_INDEX].toString();
        const jmethod = self.methods.get(key);
        args[JNI_ENV_INDEX] = jniEnv;
        const ctx = {
          backtrace: self.vaArgsBacktraces.get(this.threadId),
          jniAddress: methodPtr,
          threadId,
          methodDef: method,
          javaMethod: jmethod
        };
        self.callbackManager.doBeforeCallback(method.name, ctx, args);
        let ret = new NativeFunction(methodPtr, retType, initialparamTypes).apply(null, args);
        ret = self.callbackManager.doAfterCallback(method.name, ctx, ret);
        self.vaArgsBacktraces.delete(this.threadId);
        return ret;
      }, retType, mainParamTypes);
      return mainCallback;
    }
    createJNIVarArgInitialCallback(method, methodPtr) {
      const self = this;
      const vaArgsCallback = new NativeCallback(function() {
        const METHOD_ID_INDEX = 2;
        const methodId = arguments[METHOD_ID_INDEX].toString();
        const javaMethod = self.methods.get(methodId);
        if (self.fastMethodLookup.has(methodId)) {
          return self.fastMethodLookup.get(methodId);
        }
        const originalParams = method.args.slice(TYPE_NAME_START, TYPE_NAME_END).map((t) => types_1.Types.convertNativeJTypeToFridaType(t));
        const callbackParams = originalParams.slice(COPY_ARRAY_INDEX);
        originalParams.push("...");
        javaMethod.fridaParams.forEach((p) => {
          callbackParams.push(p === "float" ? "double" : p);
          originalParams.push(p);
        });
        const retType = types_1.Types.convertNativeJTypeToFridaType(method.ret);
        const mainCallback = self.createJNIVarArgMainCallback(method, methodPtr, originalParams, callbackParams, retType);
        self.references.add(mainCallback);
        self.fastMethodLookup.set(methodId, mainCallback);
        return mainCallback;
      }, "pointer", ["pointer", "pointer", "pointer"]);
      return vaArgsCallback;
    }
    readValue(currentPtr, type, extend) {
      let val = NULL;
      if (type === "char") {
        val = currentPtr.readS8();
      } else if (type === "int16") {
        val = currentPtr.readS16();
      } else if (type === "uint16") {
        val = currentPtr.readU16();
      } else if (type === "int") {
        val = currentPtr.readS32();
      } else if (type === "int64") {
        val = currentPtr.readS64();
      } else if (type === "float") {
        if (extend === true) {
          val = currentPtr.readDouble();
        } else {
          val = currentPtr.readFloat();
        }
      } else if (type === "double") {
        val = currentPtr.readDouble();
      } else if (type === "pointer") {
        val = currentPtr.readPointer();
      }
      return val;
    }
  }
  exports2.JNIEnvInterceptor = JNIEnvInterceptor;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/jni/x86/jni_env_interceptor_x86.js
var require_jni_env_interceptor_x86 = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JNIEnvInterceptorX86 = undefined;
  var jni_env_interceptor_1 = require_jni_env_interceptor();
  var types_1 = require_types();

  class JNIEnvInterceptorX86 extends jni_env_interceptor_1.JNIEnvInterceptor {
    constructor(references, threads, callbackManager) {
      super(references, threads, callbackManager);
      this.vaList = NULL;
      this.vaListOffset = 0;
    }
    buildVaArgParserShellcode(text, _, parser) {
      const DATA_OFFSET = 1024;
      text.add(DATA_OFFSET).writePointer(parser);
      Memory.patchCode(text, Process.pageSize, (code) => {
        const cw = new X86Writer(code, { pc: text });
        const dataOffset = DATA_OFFSET + Process.pointerSize;
        cw.putPopReg("eax");
        cw.putMovNearPtrReg(text.add(dataOffset + Process.pointerSize), "eax");
        cw.putCallAddress(parser);
        cw.putCallReg("eax");
        cw.putJmpNearPtr(text.add(dataOffset + Process.pointerSize));
        cw.flush();
      });
    }
    setUpVaListArgExtract(vaList) {
      this.vaList = vaList;
      this.vaListOffset = 0;
    }
    extractVaListArgValue(method, paramId) {
      let currentPtr = this.vaList.add(this.vaListOffset);
      this.vaListOffset += types_1.Types.sizeOf(method.fridaParams[paramId]);
      return currentPtr;
    }
    resetVaListArgExtract() {
      this.vaList = NULL;
      this.vaListOffset = 0;
    }
  }
  exports2.JNIEnvInterceptorX86 = JNIEnvInterceptorX86;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/jni/x64/jni_env_interceptor_x64.js
var require_jni_env_interceptor_x64 = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JNIEnvInterceptorX64 = undefined;
  var jni_env_interceptor_1 = require_jni_env_interceptor();

  class JNIEnvInterceptorX64 extends jni_env_interceptor_1.JNIEnvInterceptor {
    constructor(references, threads, callbackManager) {
      super(references, threads, callbackManager);
      this.grOffset = 0;
      this.grOffsetStart = 0;
      this.fpOffset = 0;
      this.fpOffsetStart = 0;
      this.overflowPtr = NULL;
      this.dataPtr = NULL;
    }
    buildVaArgParserShellcode(text, data, parser) {
      Memory.patchCode(text, Process.pageSize, (code) => {
        const cw = new X86Writer(code, { pc: text });
        const XMM_INC_VALUE = 8;
        const SKIP_FIRST_REG = 1;
        const XMM_MOV_INS_1 = 102;
        const XMM_MOV_INS_2 = 72;
        const XMM_MOV_INS_3 = 15;
        const XMM_MOV_TO_INS_4 = 126;
        const XMM_MOV_INS_5 = 199;
        const regs = [
          "rdi",
          "rsi",
          "rdx",
          "rcx",
          "r8",
          "r9",
          "rax",
          "rbx",
          "r10",
          "r11",
          "r12",
          "r13",
          "r14",
          "r15",
          "xmm0",
          "xmm1",
          "xmm2",
          "xmm3",
          "xmm4",
          "xmm5",
          "xmm6",
          "xmm7"
        ];
        let dataOffset = 0;
        let xmmOffset = 0;
        for (let i = 0;i < regs.length; i++) {
          cw.putMovNearPtrReg(data.add(dataOffset), "rdi");
          dataOffset += Process.pointerSize;
          if (i < regs.length - SKIP_FIRST_REG) {
            if (regs[i + SKIP_FIRST_REG].includes("xmm")) {
              cw.putU8(XMM_MOV_INS_1);
              cw.putU8(XMM_MOV_INS_2);
              cw.putU8(XMM_MOV_INS_3);
              cw.putU8(XMM_MOV_TO_INS_4);
              cw.putU8(XMM_MOV_INS_5 + xmmOffset * XMM_INC_VALUE);
              xmmOffset++;
            } else {
              cw.putMovRegReg("rdi", regs[i + SKIP_FIRST_REG]);
            }
          }
        }
        xmmOffset--;
        cw.putPopReg("rdi");
        cw.putMovNearPtrReg(data.add(dataOffset), "rdi");
        dataOffset += Process.pointerSize;
        cw.putCallAddress(parser);
        cw.putMovNearPtrReg(data.add(dataOffset), "rax");
        dataOffset += Process.pointerSize;
        const REG_SIZE = 2;
        const END_INDEX = 1;
        const SKIP_FIRST_COPY = 0;
        const FIRST_ELEM_INDEX = 0;
        const XMM_MOV_FROM_INS_4 = 110;
        let regRestoreOffset = dataOffset - Process.pointerSize * REG_SIZE;
        for (let i = regs.length - END_INDEX;i >= FIRST_ELEM_INDEX; i--) {
          regRestoreOffset = i * Process.pointerSize;
          cw.putMovRegNearPtr("rdi", data.add(regRestoreOffset));
          if (i > SKIP_FIRST_COPY) {
            if (regs[i].includes("xmm")) {
              cw.putU8(XMM_MOV_INS_1);
              cw.putU8(XMM_MOV_INS_2);
              cw.putU8(XMM_MOV_INS_3);
              cw.putU8(XMM_MOV_FROM_INS_4);
              cw.putU8(XMM_MOV_INS_5 + xmmOffset * XMM_INC_VALUE);
              xmmOffset--;
            } else {
              cw.putMovRegReg(regs[i], "rdi");
            }
          }
        }
        cw.putMovNearPtrReg(data.add(dataOffset), "rdi");
        const rdiBackup = dataOffset;
        dataOffset += Process.pointerSize;
        const cbAddressOffset = rdiBackup - Process.pointerSize;
        cw.putMovRegNearPtr("rdi", data.add(cbAddressOffset));
        cw.putMovNearPtrReg(data.add(dataOffset), "r13");
        const r13Backup = dataOffset;
        cw.putMovRegReg("r13", "rdi");
        cw.putMovRegNearPtr("rdi", data.add(rdiBackup));
        cw.putCallReg("r13");
        cw.putMovRegNearPtr("r13", data.add(r13Backup));
        const retAddressOffset = cbAddressOffset - Process.pointerSize;
        cw.putJmpNearPtr(data.add(retAddressOffset));
        cw.flush();
      });
    }
    setUpVaListArgExtract(vaList) {
      const FP_OFFSET = 4;
      const DATA_OFFSET = 2;
      this.grOffset = vaList.readU32();
      this.grOffsetStart = this.grOffset;
      this.fpOffset = vaList.add(FP_OFFSET).readU32();
      this.fpOffsetStart = this.fpOffset;
      this.overflowPtr = vaList.add(Process.pointerSize).readPointer();
      this.dataPtr = vaList.add(Process.pointerSize * DATA_OFFSET).readPointer();
    }
    extractVaListArgValue(method, paramId) {
      const FP_REG_SIZE = 2;
      const MAX_GR_REG_NUM = 2;
      const MAX_FP_REG_NUM = 14;
      const OFFSET = 1;
      let currentPtr = NULL;
      if (method.fridaParams[paramId] === "float" || method.fridaParams[paramId] === "double") {
        const fpDelta = this.fpOffset - this.fpOffsetStart;
        if (fpDelta / Process.pointerSize < MAX_FP_REG_NUM) {
          currentPtr = this.dataPtr.add(this.fpOffset);
          this.fpOffset += Process.pointerSize * FP_REG_SIZE;
        } else {
          const reverseId = method.fridaParams.length - paramId - OFFSET;
          currentPtr = this.overflowPtr.add(reverseId * Process.pointerSize);
        }
      } else {
        const grDelta = this.grOffset - this.grOffsetStart;
        if (grDelta / Process.pointerSize < MAX_GR_REG_NUM) {
          currentPtr = this.dataPtr.add(this.grOffset);
          this.grOffset += Process.pointerSize;
        } else {
          const reverseId = method.fridaParams.length - paramId - OFFSET;
          currentPtr = this.overflowPtr.add(reverseId * Process.pointerSize);
        }
      }
      return currentPtr;
    }
    resetVaListArgExtract() {
      this.grOffset = 0;
      this.grOffsetStart = 0;
      this.fpOffset = 0;
      this.fpOffsetStart = 0;
      this.overflowPtr = NULL;
      this.dataPtr = NULL;
    }
  }
  exports2.JNIEnvInterceptorX64 = JNIEnvInterceptorX64;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/jni/arm/jni_env_interceptor_arm.js
var require_jni_env_interceptor_arm = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JNIEnvInterceptorARM = undefined;
  var jni_env_interceptor_1 = require_jni_env_interceptor();
  var types_1 = require_types();

  class JNIEnvInterceptorARM extends jni_env_interceptor_1.JNIEnvInterceptor {
    constructor(references, threads, callbackManager) {
      super(references, threads, callbackManager);
      this.vaList = NULL;
      this.vaListOffset = 0;
    }
    createStubFunction() {
      const stub = Memory.alloc(Process.pageSize);
      Memory.patchCode(stub, Process.pageSize, (code) => {
        const cw = new ArmWriter(code, { pc: stub });
        const PUSH_LR = 3844988932;
        cw.putInstruction(PUSH_LR);
        const POP_PC = 3835555844;
        cw.putInstruction(POP_PC);
      });
      return stub;
    }
    buildVaArgParserShellcode(text, _, parser) {
      const DATA_OFFSET = 1024;
      text.add(DATA_OFFSET).writePointer(parser);
      Memory.patchCode(text, Process.pageSize, (code) => {
        const cw = new ArmWriter(code, { pc: text });
        cw.putNop();
        cw.putNop();
        cw.putNop();
        cw.putNop();
        const STR_R0_400 = 3851355136;
        cw.putInstruction(STR_R0_400);
        const STR_R1_400 = 3851359232;
        cw.putInstruction(STR_R1_400);
        const STR_R2_400 = 3851363328;
        cw.putInstruction(STR_R2_400);
        const STR_R3_400 = 3851367424;
        cw.putInstruction(STR_R3_400);
        const STR_LR_400 = 3851412480;
        cw.putInstruction(STR_LR_400);
        const LDR_R0_3E4 = 3852403668;
        cw.putInstruction(LDR_R0_3E4);
        const BLX_R0 = 3778019120;
        cw.putInstruction(BLX_R0);
        const LDR_R1_3E0 = 3852407784;
        cw.putInstruction(LDR_R1_3E0);
        const LDR_R2_3E0 = 3852411880;
        cw.putInstruction(LDR_R2_3E0);
        const LDR_R3_3E0 = 3852415976;
        cw.putInstruction(LDR_R3_3E0);
        cw.putInstruction(BLX_R0);
        const LDR_R1_3E4 = 3852407780;
        cw.putInstruction(LDR_R1_3E4);
        const BX_R1 = 3778019089;
        cw.putInstruction(BX_R1);
        cw.flush();
      });
    }
    setUpVaListArgExtract(vaList) {
      this.vaList = vaList;
      this.vaListOffset = 0;
    }
    extractVaListArgValue(method, paramId) {
      const currentPtr = this.vaList.add(this.vaListOffset);
      this.vaListOffset += types_1.Types.sizeOf(method.fridaParams[paramId]);
      return currentPtr;
    }
    resetVaListArgExtract() {
      this.vaList = NULL;
      this.vaListOffset = 0;
    }
  }
  exports2.JNIEnvInterceptorARM = JNIEnvInterceptorARM;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/jni/arm64/jni_env_interceptor_arm64.js
var require_jni_env_interceptor_arm64 = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JNIEnvInterceptorARM64 = undefined;
  var jni_env_interceptor_1 = require_jni_env_interceptor();

  class JNIEnvInterceptorARM64 extends jni_env_interceptor_1.JNIEnvInterceptor {
    constructor(references, threads, callbackManager) {
      super(references, threads, callbackManager);
      this.stack = NULL;
      this.stackIndex = 0;
      this.grTop = NULL;
      this.vrTop = NULL;
      this.grOffs = 0;
      this.grOffsIndex = 0;
      this.vrOffs = 0;
      this.vrOffsIndex = 0;
    }
    createStubFunction() {
      const stub = Memory.alloc(Process.pageSize);
      Memory.patchCode(stub, Process.pageSize, (code) => {
        const cw = new Arm64Writer(code, { pc: stub });
        const RET = 3596551104;
        cw.putInstruction(RET);
      });
      return stub;
    }
    buildVaArgParserShellcode(text, _, parser) {
      const DATA_OFFSET = 1024;
      const BITS_IN_BYTE = 8;
      const HALF = 2;
      const NUM_REGS = 31;
      const NUM_REG_NO_LR = 30;
      text.add(DATA_OFFSET).writePointer(parser);
      Memory.patchCode(text, Process.pageSize, (code) => {
        const cw = new Arm64Writer(code, { pc: text });
        const ADRP_X0_0 = 2415919104;
        cw.putInstruction(ADRP_X0_0);
        for (let i = 1;i < NUM_REGS; i++) {
          let ins = 4177526784;
          ins += i;
          const base = 1032;
          const offset = base + i * Process.pointerSize;
          ins += offset / HALF << BITS_IN_BYTE;
          cw.putInstruction(ins);
        }
        const LDR_X0_X0_400 = 4181852160;
        cw.putInstruction(LDR_X0_X0_400);
        const BLR_X0 = 3594452992;
        cw.putInstruction(BLR_X0);
        cw.putPushRegReg("x0", "sp");
        cw.putInstruction(ADRP_X0_0);
        for (let i = 1;i < NUM_REG_NO_LR; i++) {
          let ins = 4181721088;
          ins += i;
          const base = 1032;
          const offset = base + i * Process.pointerSize;
          ins += offset / HALF << BITS_IN_BYTE;
          cw.putInstruction(ins);
        }
        cw.putPopRegReg("x0", "sp");
        cw.putInstruction(BLR_X0);
        const ADRP_X1_0 = 2415919105;
        cw.putInstruction(ADRP_X1_0);
        const LDR_X2_X1_4F8 = 4181883938;
        cw.putInstruction(LDR_X2_X1_4F8);
        const BR_X2 = 3592355904;
        cw.putInstruction(BR_X2);
        cw.flush();
      });
    }
    setUpVaListArgExtract(vaList) {
      const vrStart = 2;
      const grOffset = 3;
      const vrOffset = 4;
      this.stack = vaList.readPointer();
      this.stackIndex = 0;
      this.grTop = vaList.add(Process.pointerSize).readPointer();
      this.vrTop = vaList.add(Process.pointerSize * vrStart).readPointer();
      this.grOffs = vaList.add(Process.pointerSize * grOffset).readS32();
      this.grOffsIndex = 0;
      this.vrOffs = vaList.add(Process.pointerSize * grOffset + vrOffset).readS32();
      this.vrOffsIndex = 0;
    }
    extractVaListArgValue(method, paramId) {
      const MAX_VR_REG_NUM = 8;
      const VR_REG_SIZE = 2;
      const MAX_GR_REG_NUM = 4;
      let currentPtr = NULL;
      if (method.fridaParams[paramId] === "float" || method.fridaParams[paramId] === "double") {
        if (this.vrOffsIndex < MAX_VR_REG_NUM) {
          currentPtr = this.vrTop.add(this.vrOffs).add(this.vrOffsIndex * Process.pointerSize * VR_REG_SIZE);
          this.vrOffsIndex++;
        } else {
          currentPtr = this.stack.add(this.stackIndex * Process.pointerSize);
          this.stackIndex++;
        }
      } else {
        if (this.grOffsIndex < MAX_GR_REG_NUM) {
          currentPtr = this.grTop.add(this.grOffs).add(this.grOffsIndex * Process.pointerSize);
          this.grOffsIndex++;
        } else {
          currentPtr = this.stack.add(this.stackIndex * Process.pointerSize);
          this.stackIndex++;
        }
      }
      return currentPtr;
    }
    resetVaListArgExtract() {
      this.stack = NULL;
      this.stackIndex = 0;
      this.grTop = NULL;
      this.vrTop = NULL;
      this.grOffs = 0;
      this.grOffsIndex = 0;
      this.vrOffs = 0;
      this.vrOffsIndex = 0;
    }
  }
  exports2.JNIEnvInterceptorARM64 = JNIEnvInterceptorARM64;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/jni/java_vm.js
var require_java_vm2 = __commonJS(function(exports2) {
  var __importDefault = exports2 && exports2.__importDefault || function(mod) {
    return mod && mod.__esModule ? mod : { default: mod };
  };
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JavaVM = undefined;
  var java_vm_json_1 = __importDefault(require_java_vm());

  class JavaVM {
    constructor() {
      this._methods = java_vm_json_1.default;
    }
    get methods() {
      return this._methods;
    }
    static getInstance() {
      if (JavaVM.instance === undefined) {
        JavaVM.instance = new JavaVM;
      }
      return JavaVM.instance;
    }
  }
  exports2.JavaVM = JavaVM;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/jni/java_vm_interceptor.js
var require_java_vm_interceptor = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JavaVMInterceptor = undefined;
  var java_vm_1 = require_java_vm2();
  var types_1 = require_types();
  var config_1 = require_config();
  var JAVA_VM_INDEX = 0;
  var JNI_OK = 0;
  var JNI_ENV_INDEX = 1;

  class JavaVMInterceptor {
    constructor(references, threads, jniEnvInterceptor, callbackManager) {
      this.references = references;
      this.threads = threads;
      this.jniEnvInterceptor = jniEnvInterceptor;
      this.callbackManager = callbackManager;
      this.shadowJavaVM = NULL;
    }
    isInitialised() {
      return !this.shadowJavaVM.isNull();
    }
    get() {
      return this.shadowJavaVM;
    }
    create() {
      const javaVMOffset = 3;
      const javaVMLength = 8;
      const javaVM = this.threads.getJavaVM();
      const newJavaVMStruct = Memory.alloc(Process.pointerSize * javaVMLength);
      this.references.add(newJavaVMStruct);
      const newJavaVM = Memory.alloc(Process.pointerSize);
      newJavaVM.writePointer(newJavaVMStruct);
      for (let i = javaVMOffset;i < javaVMLength; i++) {
        const offset = i * Process.pointerSize;
        const javaVMStruct = javaVM.readPointer();
        const methodAddr = javaVMStruct.add(offset).readPointer();
        const callback = this.createJavaVMIntercept(i, methodAddr);
        const trampoline = this.jniEnvInterceptor.createStubFunction();
        this.references.add(trampoline);
        Interceptor.replace(trampoline, callback);
        newJavaVMStruct.add(offset).writePointer(trampoline);
      }
      this.shadowJavaVM = newJavaVM;
      return newJavaVM;
    }
    createJavaVMIntercept(id, methodAddr) {
      const self = this;
      const method = java_vm_1.JavaVM.getInstance().methods[id];
      const config = config_1.Config.getInstance();
      const fridaArgs = method.args.map((a) => types_1.Types.convertNativeJTypeToFridaType(a));
      const fridaRet = types_1.Types.convertNativeJTypeToFridaType(method.ret);
      const nativeFunction = new NativeFunction(methodAddr, fridaRet, fridaArgs);
      const nativeCallback = new NativeCallback(function() {
        const threadId = this.threadId;
        const javaVM = self.threads.getJavaVM();
        let localArgs = [].slice.call(arguments);
        let jniEnv = NULL;
        localArgs[JAVA_VM_INDEX] = javaVM;
        const ctx = {
          methodDef: method,
          jniAddress: methodAddr,
          threadId
        };
        if (config.backtrace === "accurate") {
          ctx.backtrace = Thread.backtrace(this.context, Backtracer.ACCURATE);
        } else if (config.backtrace === "fuzzy") {
          ctx.backtrace = Thread.backtrace(this.context, Backtracer.FUZZY);
        }
        self.callbackManager.doBeforeCallback(method.name, ctx, localArgs);
        let ret = nativeFunction.apply(null, localArgs);
        ret = self.callbackManager.doAfterCallback(method.name, ctx, ret);
        if (method.name === "GetEnv" || method.name === "AttachCurrentThread" || method.name === "AttachCurrentThreadAsDaemon") {
          if (ret === JNI_OK) {
            self.threads.setJNIEnv(threadId, localArgs[JNI_ENV_INDEX].readPointer());
          }
          if (!self.jniEnvInterceptor.isInitialised()) {
            jniEnv = self.jniEnvInterceptor.create();
          } else {
            jniEnv = self.jniEnvInterceptor.get();
          }
          localArgs[JNI_ENV_INDEX].writePointer(jniEnv);
        }
        return ret;
      }, fridaRet, fridaArgs);
      this.references.add(nativeCallback);
      return nativeCallback;
    }
  }
  exports2.JavaVMInterceptor = JavaVMInterceptor;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/jni/jni_thread_manager.js
var require_jni_thread_manager = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JNIThreadManager = undefined;

  class JNIThreadManager {
    constructor() {
      this.threads = {};
      this.shadowJavaVM = NULL;
    }
    getJavaVM() {
      return this.shadowJavaVM;
    }
    hasJavaVM() {
      return !this.shadowJavaVM.isNull();
    }
    setJavaVM(javaVM) {
      this.shadowJavaVM = javaVM;
    }
    getJNIEnv(threadId) {
      if (this.threads[threadId] !== undefined) {
        return this.threads[threadId];
      } else {
        return NULL;
      }
    }
    hasJNIEnv(threadId) {
      return !this.getJNIEnv(threadId).isNull();
    }
    setJNIEnv(threadId, jniEnv) {
      this.createEntry(threadId, jniEnv);
    }
    needsJNIEnvUpdate(threadId, jniEnv) {
      const entry = this.getEntry(threadId);
      if (entry === undefined || !entry.equals(jniEnv)) {
        return true;
      }
      return false;
    }
    createEntry(threadId, jniEnv) {
      this.threads[threadId] = jniEnv;
    }
    getEntry(threadId) {
      return this.threads[threadId];
    }
  }
  exports2.JNIThreadManager = JNIThreadManager;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/engine.js
var require_engine = __commonJS(function(exports2) {
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.run = undefined;
  var reference_manager_1 = require_reference_manager();
  var config_1 = require_config();
  var jni_env_interceptor_x86_1 = require_jni_env_interceptor_x86();
  var jni_env_interceptor_x64_1 = require_jni_env_interceptor_x64();
  var jni_env_interceptor_arm_1 = require_jni_env_interceptor_arm();
  var jni_env_interceptor_arm64_1 = require_jni_env_interceptor_arm64();
  var java_vm_interceptor_1 = require_java_vm_interceptor();
  var JavaVMInterceptor = java_vm_interceptor_1.JavaVMInterceptor || java_vm_interceptor_1.default && java_vm_interceptor_1.default.JavaVMInterceptor;
  var jni_thread_manager_1 = require_jni_thread_manager();
  var _1 = require_dist();
  function run(callbackManager) {
    const JNI_ENV_INDEX = 0;
    const JAVA_VM_INDEX = 0;
    const LIB_TRACK_FIRST_INDEX = 0;
    const threads = new jni_thread_manager_1.JNIThreadManager;
    const references = new reference_manager_1.ReferenceManager;
    let jniEnvInterceptor = undefined;
    if (Process.arch === "ia32") {
      jniEnvInterceptor = new jni_env_interceptor_x86_1.JNIEnvInterceptorX86(references, threads, callbackManager);
    } else if (Process.arch === "x64") {
      jniEnvInterceptor = new jni_env_interceptor_x64_1.JNIEnvInterceptorX64(references, threads, callbackManager);
    } else if (Process.arch === "arm") {
      jniEnvInterceptor = new jni_env_interceptor_arm_1.JNIEnvInterceptorARM(references, threads, callbackManager);
    } else if (Process.arch === "arm64") {
      jniEnvInterceptor = new jni_env_interceptor_arm64_1.JNIEnvInterceptorARM64(references, threads, callbackManager);
    }
    if (jniEnvInterceptor === undefined) {
      throw new Error(Process.arch + " currently unsupported, please file an issue.");
    }
    const javaVMInterceptor = new JavaVMInterceptor(references, threads, jniEnvInterceptor, callbackManager);
    jniEnvInterceptor.setJavaVMInterceptor(javaVMInterceptor);
    const trackedLibs = new Map;
    const libBlacklist = new Map;
    function checkLibrary(path) {
      const EMPTY_ARRAY_LENGTH = 0;
      const ONE_ELEMENT_ARRAY_LENGTH = 1;
      let willFollowLib = false;
      if (path === null) {
        return false;
      }
      _1.JNILibraryWatcher.doCallback(path);
      const config = config_1.Config.getInstance();
      if (config.libraries.length === ONE_ELEMENT_ARRAY_LENGTH) {
        if (config.libraries[LIB_TRACK_FIRST_INDEX] === "*") {
          willFollowLib = true;
        }
      }
      if (!willFollowLib) {
        willFollowLib = config.libraries.filter((l) => path.includes(l)).length > EMPTY_ARRAY_LENGTH;
      }
      return willFollowLib;
    }
    function interceptJNIOnLoad(jniOnLoadAddr) {
      return safeAttach(jniOnLoadAddr, {
        onEnter(args) {
          let shadowJavaVM = NULL;
          const javaVM = ptr(args[JAVA_VM_INDEX].toString());
          if (!threads.hasJavaVM()) {
            threads.setJavaVM(javaVM);
          }
          if (!javaVMInterceptor.isInitialised()) {
            shadowJavaVM = javaVMInterceptor.create();
          } else {
            shadowJavaVM = javaVMInterceptor.get();
          }
          args[JAVA_VM_INDEX] = shadowJavaVM;
        }
      });
    }
    function interceptJNIFunction(jniFunctionAddr) {
      return safeAttach(jniFunctionAddr, {
        onEnter(args) {
          if (jniEnvInterceptor === undefined) {
            return;
          }
          const threadId = this.threadId;
          const jniEnv = ptr(args[JNI_ENV_INDEX].toString());
          let shadowJNIEnv = NULL;
          threads.setJNIEnv(threadId, jniEnv);
          if (!jniEnvInterceptor.isInitialised()) {
            shadowJNIEnv = jniEnvInterceptor.create();
          } else {
            shadowJNIEnv = jniEnvInterceptor.get();
          }
          args[JNI_ENV_INDEX] = shadowJNIEnv;
        }
      });
    }
    const attachedListeners = [];
    function findGlobalExport(sym) {
      if (typeof Module !== "undefined" && typeof Module.findGlobalExportByName === "function") {
        try {
          var a = Module.findGlobalExportByName(sym);
          if (a)
            return a;
        } catch (e) {}
      }
      if (typeof Module !== "undefined" && typeof Module.findExportByName === "function") {
        try {
          var a = Module.findExportByName(null, sym);
          if (a)
            return a;
        } catch (e) {}
      }
      if (typeof Process !== "undefined" && typeof Process.findExportByName === "function") {
        try {
          var a = Process.findExportByName(null, sym);
          if (a)
            return a;
        } catch (e) {}
      }
      var common = ["libdl.so", "libc.so", "linker", "linker64", "libart.so"];
      for (var i = 0;i < common.length; i++) {
        try {
          var m = Process.findModuleByName(common[i]);
          if (m && typeof m.findExportByName === "function") {
            var a = m.findExportByName(sym);
            if (a)
              return a;
          }
        } catch (e) {}
      }
      return null;
    }
    function safeAttach(target, callbacks) {
      try {
        var l = Interceptor.attach(target, callbacks);
        attachedListeners.push(l);
        return l;
      } catch (e) {
        return null;
      }
    }
    function teardown() {
      for (var i = 0;i < attachedListeners.length; i++) {
        try {
          attachedListeners[i].detach();
        } catch (e) {}
      }
      attachedListeners.length = 0;
      if (callbackManager && typeof callbackManager.clear === "function") {
        try {
          callbackManager.clear();
        } catch (e) {}
      }
    }
    _1.teardownImpl = teardown;
    function hookModuleExports(mod) {
      if (!mod)
        return;
      try {
        var exps = mod.enumerateExports();
        for (var j = 0;j < exps.length; j++) {
          var exp = exps[j];
          if (exp.type === "function") {
            if (exp.name === "JNI_OnLoad") {
              interceptJNIOnLoad(exp.address);
            } else if (exp.name.indexOf("Java_") === 0) {
              interceptJNIFunction(exp.address);
            }
          }
        }
      } catch (e) {}
    }
    function scanExistingModules() {
      try {
        var mods = Process.enumerateModules();
        for (var i = 0;i < mods.length; i++) {
          var mod = mods[i];
          if (checkLibrary(mod.path) || checkLibrary(mod.name)) {
            trackedLibs.set(mod.name, true);
            if (mod.path)
              trackedLibs.set(mod.path, true);
            hookModuleExports(mod);
          }
        }
      } catch (e) {}
    }
    const dlopenRef = findGlobalExport("dlopen");
    const dlsymRef = findGlobalExport("dlsym");
    const dlcloseRef = findGlobalExport("dlclose");
    if (dlopenRef !== null && dlsymRef !== null && dlcloseRef !== null) {
      const HANDLE_INDEX = 0;
      safeAttach(dlopenRef, {
        onEnter(args) {
          try {
            this.libPath = args[0].readCString();
          } catch (e) {
            this.libPath = null;
          }
        },
        onLeave(retval) {
          if (this.libPath !== null && !retval.isNull()) {
            if (checkLibrary(this.libPath)) {
              trackedLibs.set(retval.toString(), true);
            } else {
              libBlacklist.set(retval.toString(), true);
            }
          }
        }
      });
      const dlsym = new NativeFunction(dlsymRef, "pointer", ["pointer", "pointer"]);
      safeAttach(dlsym, {
        onEnter(args) {
          const SYMBOL_INDEX = 1;
          this.handle = ptr(args[HANDLE_INDEX].toString());
          if (libBlacklist.has(this.handle)) {
            return;
          }
          this.symbol = args[SYMBOL_INDEX].readCString();
        },
        onLeave(retval) {
          if (retval.isNull() || libBlacklist.has(this.handle)) {
            return;
          }
          const config = config_1.Config.getInstance();
          const EMPTY_ARRAY_LEN = 0;
          if (config.includeExport.length > EMPTY_ARRAY_LEN) {
            const included = config.includeExport.filter((i) => this.symbol.includes(i));
            if (included.length === EMPTY_ARRAY_LEN) {
              return;
            }
          }
          if (config.excludeExport.length > EMPTY_ARRAY_LEN) {
            const excluded = config.excludeExport.filter((e) => this.symbol.includes(e));
            if (excluded.length > EMPTY_ARRAY_LEN) {
              return;
            }
          }
          if (!trackedLibs.has(this.handle)) {
            const mod = Process.findModuleByAddress(retval);
            if (mod !== null && checkLibrary(mod.path)) {
              trackedLibs.set(this.handle, true);
            }
          }
          if (trackedLibs.has(this.handle)) {
            const symbol = this.symbol;
            if (symbol === "JNI_OnLoad") {
              interceptJNIOnLoad(ptr(retval.toString()));
            } else if (symbol.startsWith("Java_")) {
              interceptJNIFunction(ptr(retval.toString()));
            }
          } else {
            let name = config.libraries[HANDLE_INDEX];
            if (name !== "*") {
              const mod = Process.findModuleByAddress(retval);
              if (mod === null) {
                return;
              }
              name = mod.name;
            }
            if (/lib.+\.so/.exec(name) === null) {
              return;
            }
            if (config.libraries.includes(name) || name === "*") {
              interceptJNIFunction(ptr(retval.toString()));
            }
          }
        }
      });
      const dlclose = new NativeFunction(dlcloseRef, "int", ["pointer"]);
      safeAttach(dlclose, {
        onEnter(args) {
          const handle = args[HANDLE_INDEX].toString();
          if (trackedLibs.has(handle)) {
            this.handle = handle;
          }
        },
        onLeave(retval) {
          if (this.handle !== undefined) {
            if (retval.isNull()) {
              trackedLibs.delete(this.handle);
            }
          }
        }
      });
    }
    scanExistingModules();
  }
  exports2.teardown = function() {
    if (_1.teardownImpl)
      _1.teardownImpl();
  };
  exports2.run = run;
});

// ../../../../../private/var/folders/kn/406cvrs96yq6z_9kpzs6rgfr0000gn/T/jnitrace-bundle-build-8Go6vz/package/dist/index.js
var require_dist = __commonJS(function(exports2) {
  var __importDefault = exports2 && exports2.__importDefault || function(mod) {
    return mod && mod.__esModule ? mod : { default: mod };
  };
  Object.defineProperty(exports2, "__esModule", { value: true });
  exports2.JavaMethod = exports2.JNIMethod = exports2.ConfigBuilder = exports2.Config = exports2.JNIInvocationListener = exports2.JNINativeReturnValue = exports2.JNILibraryWatcher = exports2.JNIInterceptor = undefined;
  var config_1 = require_config();
  Object.defineProperty(exports2, "Config", { enumerable: true, get: function() {
    return config_1.Config;
  } });
  var config_builder_1 = require_config_builder();
  Object.defineProperty(exports2, "ConfigBuilder", { enumerable: true, get: function() {
    return config_builder_1.ConfigBuilder;
  } });
  var jni_callback_manager_1 = require_jni_callback_manager();
  var jni_method_1 = require_jni_method();
  Object.defineProperty(exports2, "JNIMethod", { enumerable: true, get: function() {
    return jni_method_1.JNIMethod;
  } });
  var java_method_1 = require_java_method();
  Object.defineProperty(exports2, "JavaMethod", { enumerable: true, get: function() {
    return java_method_1.JavaMethod;
  } });
  var jni_env_json_1 = __importDefault(require_jni_env());
  var java_vm_json_1 = __importDefault(require_java_vm());
  var engine = require_engine();
  var globalCallbackManager = new jni_callback_manager_1.JNICallbackManager;

  class JNINativeReturnValue {
    constructor(value) {
      this.value = value;
    }
    get() {
      return this.value;
    }
    replace(value) {
      this.value = value;
    }
  }
  exports2.JNINativeReturnValue = JNINativeReturnValue;

  class JNIInvocationListener {
    constructor(callbacks, method) {
      this.callbacks = callbacks;
      this.method = method;
    }
    detach() {
      if (this.callbacks.has(this.method)) {
        this.callbacks.delete(this.method);
      }
    }
  }
  exports2.JNIInvocationListener = JNIInvocationListener;
  var JNIInterceptor;
  (function(JNIInterceptor) {
    let callbackManager = globalCallbackManager;
    function attach(method, callback) {
      if (Process.platform === "darwin") {
        for (let i = 4;i < jni_env_json_1.default.length; i++) {
          const el = jni_env_json_1.default[i];
          if (el.name === method && el.args[el.args.length - 1] === "...") {
            throw new Error("Variadic JNI method '" + method + "' cannot be intercepted on Darwin host due to Apple Silicon ABI/W^X constraints; use Call*MethodA/Call*MethodV or run on Android target.");
          }
        }
      }
      for (let i = 4;i < jni_env_json_1.default.length; i++) {
        const element = jni_env_json_1.default[i];
        if (element.name === method) {
          return callbackManager.addCallback(method, callback);
        }
      }
      for (let i = 3;i < java_vm_json_1.default.length; i++) {
        const element = java_vm_json_1.default[i];
        if (element.name === method) {
          return callbackManager.addCallback(method, callback);
        }
      }
      throw new Error("Method name (" + method + ") is not a valid JNI method.");
    }
    JNIInterceptor.attach = attach;
    function detatchAll() {
      callbackManager.clear();
    }
    JNIInterceptor.detatchAll = detatchAll;
  })(JNIInterceptor || (JNIInterceptor = {}));
  exports2.JNIInterceptor = JNIInterceptor;
  var JNILibraryWatcher;
  (function(JNILibraryWatcher) {
    let callback = undefined;
    function setCallback(cb) {
      callback = cb;
    }
    JNILibraryWatcher.setCallback = setCallback;
    function doCallback(library) {
      if (callback?.onLoaded !== undefined) {
        callback.onLoaded(library);
      }
    }
    JNILibraryWatcher.doCallback = doCallback;
  })(JNILibraryWatcher || (JNILibraryWatcher = {}));
  exports2.JNILibraryWatcher = JNILibraryWatcher;
  exports2.teardown = function() {
    if (exports2.teardownImpl)
      exports2.teardownImpl();
  };
  JNIInterceptor.teardown = exports2.teardown;
  engine.run(globalCallbackManager);
});
module.exports = require_dist();
