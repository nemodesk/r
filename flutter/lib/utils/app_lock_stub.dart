/// Web/no-native-core fallback. The application lock is Windows-only.
class AppLockNative {
  AppLockNative._();

  static final AppLockNative instance = AppLockNative._();

  bool get isEnabled => false;

  bool ensureUnlocked() => true;

  bool verify(String password) => false;

  int setPassword(String oldPassword, String newPassword) => 3;

  int disable(String password) => 3;

  String statusMessage(int status) => '';
}
