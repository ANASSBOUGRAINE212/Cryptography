import '../models.dart';
import 'api_client.dart';
import 'identity_store.dart';

class AuthService {
  AuthService({IdentityStore? identityStore})
      : _identityStore = identityStore ?? IdentityStore();

  final IdentityStore _identityStore;

  Future<UserSession?> restoreSession() => _identityStore.restoreSession();

  Future<UserSession> register(String username, String password) async {
    final api = ApiClient(token: '');
    late final Map<String, dynamic> response;
    try {
      response = await api.register(
        username: username.trim(),
        password: password,
      );
    } finally {
      api.close();
    }
    final normalizedUsername = response['username'] as String;
    final session = UserSession(
      username: normalizedUsername,
      token: response['token'] as String,
    );
    await _identityStore.saveSession(session);
    return session;
  }

  Future<UserSession> login(String username, String password) async {
    final api = ApiClient(token: '');
    late final Map<String, dynamic> response;
    try {
      response = await api.login(username: username.trim(), password: password);
    } finally {
      api.close();
    }
    final normalizedUsername = response['username'] as String;
    final session = UserSession(
      username: normalizedUsername,
      token: response['token'] as String,
    );
    await _identityStore.saveSession(session);
    return session;
  }

  Future<void> logout() => _identityStore.clearSession();

  Future<int> loadAesBits() => _identityStore.loadAesBits();

  Future<void> saveAesBits(int bits) => _identityStore.saveAesBits(bits);
}

class AuthException implements Exception {
  const AuthException(this.message);
  final String message;
  @override
  String toString() => message;
}
