import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// Remembers which chat attachments the user has saved on this device.
class SavedAttachmentStore {
  SavedAttachmentStore({FlutterSecureStorage? storage})
      : _storage = storage ?? const FlutterSecureStorage();

  static const _storageKey = 'chat.saved_attachment_ids';
  final FlutterSecureStorage _storage;

  Future<bool> contains(String id) async {
    final savedIds = await _readIds();
    return savedIds.contains(id);
  }

  Future<void> markSaved(String id) async {
    final savedIds = await _readIds();
    if (savedIds.add(id)) {
      await _storage.write(key: _storageKey, value: savedIds.join('\n'));
    }
  }

  Future<Set<String>> _readIds() async {
    final value = await _storage.read(key: _storageKey);
    if (value == null || value.isEmpty) return <String>{};
    return value.split('\n').where((id) => id.isNotEmpty).toSet();
  }
}
