import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import '../models.dart';

class IdentityStore {
  IdentityStore({FlutterSecureStorage? storage})
      : _storage = storage ?? const FlutterSecureStorage();

  final FlutterSecureStorage _storage;

  Future<void> saveSession(UserSession session) async {
    await _storage.write(key: 'session.username', value: session.username);
    await _storage.write(key: 'session.token', value: session.token);
  }

  Future<UserSession?> restoreSession() async {
    final username = await _storage.read(key: 'session.username');
    final token = await _storage.read(key: 'session.token');
    if (username == null || token == null) return null;
    return UserSession(username: username, token: token);
  }

  Future<void> clearSession() async {
    await _storage.delete(key: 'session.username');
    await _storage.delete(key: 'session.token');
  }

  Future<int> loadAesBits() async {
    final value = await _storage.read(key: 'settings.aes_bits');
    final parsed = int.tryParse(value ?? '128') ?? 128;
    return const {128, 192, 256}.contains(parsed) ? parsed : 128;
  }

  Future<void> saveAesBits(int bits) =>
      _storage.write(key: 'settings.aes_bits', value: '$bits');

  Future<String?> trustedFingerprint(String username) =>
      _storage.read(key: 'trusted.rsa.$username');

  Future<void> trustFingerprint(String username, String fingerprint) =>
      _storage.write(key: 'trusted.rsa.$username', value: fingerprint);
}
