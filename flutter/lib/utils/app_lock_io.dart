import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

/// Direct C ABI for the local application lock implemented in Rust.
///
/// Only Windows exposes UI for this feature. Keeping these bindings here
/// avoids modifying the generated flutter_rust_bridge file.
class AppLockNative {
  AppLockNative._() {
    if (!Platform.isWindows) return;
    final lib = DynamicLibrary.open('librustdesk.dll');
    _isEnabled = lib.lookupFunction<Int32 Function(), int Function()>(
        'app_lock_is_enabled');
    _verify = lib.lookupFunction<
        Int32 Function(Pointer<Utf8>), int Function(Pointer<Utf8>)>(
        'app_lock_verify');
    _setPassword = lib.lookupFunction<
        Int32 Function(Pointer<Utf8>, Pointer<Utf8>),
        int Function(Pointer<Utf8>, Pointer<Utf8>)>('app_lock_set_password');
    _disable = lib.lookupFunction<Int32 Function(Pointer<Utf8>),
        int Function(Pointer<Utf8>)>('app_lock_disable');
    _statusMessage = lib.lookupFunction<Pointer<Utf8> Function(Int32),
        Pointer<Utf8> Function(int)>('app_lock_status_message');
    _freeString = lib.lookupFunction<Void Function(Pointer<Utf8>),
        void Function(Pointer<Utf8>)>('app_lock_free_string');
    _ensureUnlocked = lib.lookupFunction<Int32 Function(IntPtr),
        int Function(int)>('app_lock_ensure_unlocked');
  }

  static final AppLockNative instance = AppLockNative._();

  int Function()? _isEnabled;
  int Function(Pointer<Utf8>)? _verify;
  int Function(Pointer<Utf8>, Pointer<Utf8>)? _setPassword;
  int Function(Pointer<Utf8>)? _disable;
  Pointer<Utf8> Function(int)? _statusMessage;
  void Function(Pointer<Utf8>)? _freeString;
  int Function(int)? _ensureUnlocked;

  bool get isEnabled => _isEnabled?.call() == 1;

  /// Native password dialog used by the tray and explicit Quit action.
  /// Returns false when cancelled or when the core cannot be reached.
  bool ensureUnlocked() => _ensureUnlocked?.call(0) == 1;

  bool verify(String password) {
    if (_verify == null) return false;
    final ptr = password.toNativeUtf8();
    try {
      return _verify!(ptr) == 1;
    } finally {
      malloc.free(ptr);
    }
  }

  /// 0 = success, 1 = wrong current password, 2 = invalid new password,
  /// 3 = persistence failure.
  int setPassword(String oldPassword, String newPassword) {
    if (_setPassword == null) return 3;
    final oldPtr = oldPassword.toNativeUtf8();
    final newPtr = newPassword.toNativeUtf8();
    try {
      return _setPassword!(oldPtr, newPtr);
    } finally {
      malloc.free(oldPtr);
      malloc.free(newPtr);
    }
  }

  int disable(String password) {
    if (_disable == null) return 3;
    final ptr = password.toNativeUtf8();
    try {
      return _disable!(ptr);
    } finally {
      malloc.free(ptr);
    }
  }

  String statusMessage(int status) {
    if (_statusMessage == null || _freeString == null) return '';
    final ptr = _statusMessage!(status);
    if (ptr == nullptr) return '';
    try {
      return ptr.toDartString();
    } finally {
      _freeString!(ptr);
    }
  }
}
