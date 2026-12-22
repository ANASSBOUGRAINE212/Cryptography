import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:http/http.dart' as http;
import 'package:http_parser/http_parser.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

import '../models.dart';
import '../utils/media_types.dart';

const defaultApiUrl = String.fromEnvironment(
  'API_BASE_URL',
  defaultValue: 'http://10.0.2.2:8080',
);

class ApiClient {
  ApiClient({required this.token, String baseUrl = defaultApiUrl})
      : baseUri = Uri.parse(baseUrl);

  final String token;
  final Uri baseUri;
  final http.Client _http = http.Client();

  Future<Map<String, dynamic>> register({
    required String username,
    required String password,
  }) async {
    return _request(
      'POST',
      '/auth/register',
      body: {
        'username': username,
        'password': password,
      },
      authenticated: false,
      timeout: const Duration(minutes: 2),
    );
  }

  Future<Map<String, dynamic>> login({
    required String username,
    required String password,
  }) async {
    return _request(
      'POST',
      '/auth/login',
      body: {'username': username, 'password': password},
      authenticated: false,
    );
  }

  Future<List<UserProfile>> users() async {
    final response = await _request('GET', '/users');
    return (response['items'] as List<dynamic>)
        .map((item) => UserProfile.fromJson(item as Map<String, dynamic>))
        .toList();
  }

  Future<Map<String, List<String>>> contacts() async {
    final response = await _request('GET', '/contacts');
    return {
      for (final key in ['friends', 'incoming', 'outgoing'])
        key: (response[key] as List<dynamic>? ?? const []).cast<String>(),
    };
  }

  Future<void> sendFriendRequest(String username) async {
    await _request('POST', '/friend-requests', body: {'recipient': username});
  }

  Future<void> acceptContact(String username) async {
    await _request('POST', '/contacts/${Uri.encodeComponent(username)}/accept');
  }

  Future<void> removeContact(String username) async {
    await _request('DELETE', '/contacts/${Uri.encodeComponent(username)}');
  }

  Future<Set<String>> pinnedChats() async {
    final response = await _request('GET', '/pins');
    return (response['items'] as List<dynamic>? ?? const [])
        .cast<String>()
        .toSet();
  }

  Future<void> pinChat(String username) =>
      _request('POST', '/pins/${Uri.encodeComponent(username)}').then((_) {});

  Future<void> unpinChat(String username) =>
      _request('DELETE', '/pins/${Uri.encodeComponent(username)}').then((_) {});

  Future<Map<String, dynamic>> contactKeys(String username) =>
      _request('GET', '/contacts/${Uri.encodeComponent(username)}/keys');

  Future<Set<String>> blockedUsers() async {
    final response = await _request('GET', '/safety/blocked');
    return (response['items'] as List<dynamic>? ?? const [])
        .cast<String>()
        .toSet();
  }

  Future<void> blockUser(String username) =>
      _request('POST', '/safety/block/${Uri.encodeComponent(username)}')
          .then((_) {});

  Future<void> unblockUser(String username) =>
      _request('DELETE', '/safety/block/${Uri.encodeComponent(username)}')
          .then((_) {});

  Future<void> reportUser(String username, String reason) => _request(
        'POST',
        '/safety/report/${Uri.encodeComponent(username)}',
        body: {'reason': reason},
      ).then((_) {});

  Future<List<ChatGroup>> groups() async {
    final response = await _request('GET', '/groups');
    return (response['items'] as List<dynamic>? ?? const [])
        .map((item) => ChatGroup.fromJson(item as Map<String, dynamic>))
        .toList();
  }

  Future<ChatGroup> createGroup(String name, List<String> members) async {
    final response = await _request('POST', '/groups',
        body: {'name': name, 'members': members});
    return ChatGroup.fromJson(response);
  }

  Future<void> addGroupMember(String groupId, String username) => _request(
        'POST',
        '/groups/${Uri.encodeComponent(groupId)}/members',
        body: {'username': username},
      ).then((_) {});

  Future<List<Map<String, dynamic>>> groupMembers(String groupId) async {
    final response = await _request(
        'GET', '/groups/${Uri.encodeComponent(groupId)}/members');
    return (response['items'] as List<dynamic>? ?? const [])
        .map((item) => Map<String, dynamic>.from(item as Map))
        .toList();
  }

  Future<void> removeGroupMember(String groupId, String username) => _request(
        'DELETE',
        '/groups/${Uri.encodeComponent(groupId)}/members/${Uri.encodeComponent(username)}',
      ).then((_) {});

  Future<List<Map<String, dynamic>>> groupMessages(String groupId) async {
    final response = await _request(
        'GET', '/groups/${Uri.encodeComponent(groupId)}/messages');
    return (response['items'] as List<dynamic>? ?? const [])
        .map((item) => Map<String, dynamic>.from(item as Map))
        .toList();
  }

  Future<Map<String, dynamic>> sendGroupMessage(
          String groupId, String message) =>
      _request('POST', '/groups/${Uri.encodeComponent(groupId)}/messages',
          body: {'message': message});

  Future<List<Map<String, dynamic>>> messages(String peerUsername) async {
    // The server verifies and decrypts every message with the project's
    // educational RSA/AES implementation, so a long chat can take longer than
    // the short timeout used by ordinary API calls.
    final response = await _request(
      'GET',
      '/messages/${Uri.encodeComponent(peerUsername)}',
      timeout: const Duration(minutes: 2),
    );
    return (response['items'] as List<dynamic>)
        .map((item) => Map<String, dynamic>.from(item as Map))
        .toList();
  }

  Future<List<Map<String, dynamic>>> searchMessages(String query) async {
    final response = await _request('GET', '/messages/search',
        queryParameters: {'q': query});
    return (response['items'] as List<dynamic>? ?? const [])
        .map((item) => Map<String, dynamic>.from(item as Map))
        .toList();
  }

  Future<void> markRead(String peerUsername) => _request(
        'POST',
        '/messages/read/${Uri.encodeComponent(peerUsername)}',
      ).then((_) {});

  Future<void> editMessage(String messageId, String message) => _request(
        'PUT',
        '/messages/${Uri.encodeComponent(messageId)}',
        body: {'message': message},
      ).then((_) {});

  Future<void> deleteMessage(String messageId) => _request(
        'DELETE',
        '/messages/${Uri.encodeComponent(messageId)}',
      ).then((_) {});

  Future<List<Map<String, dynamic>>> messageVersions(String messageId) async {
    final response = await _request(
        'GET', '/messages/${Uri.encodeComponent(messageId)}/versions');
    return (response['items'] as List<dynamic>? ?? const [])
        .map((item) => Map<String, dynamic>.from(item as Map))
        .toList();
  }

  Future<Map<String, dynamic>> sendMessage({
    required String recipient,
    required String message,
    required String aesAlgorithm,
  }) async {
    return _request(
      'POST',
      '/messages',
      body: {
        'recipient': recipient,
        'message': message,
        'aes_algorithm': aesAlgorithm,
      },
    );
  }

  Future<Map<String, dynamic>> securityStatus({int aesBits = 128}) =>
      _request('GET', '/security/status',
          queryParameters: {'aes_bits': '$aesBits'});

  Future<Map<String, dynamic>> serverCertificate() =>
      _request('GET', '/security/certificate');

  Future<Map<String, dynamic>> setThreatSeverity(String severity) =>
      _request('POST', '/security/threat', body: {'severity': severity});

  Future<Map<String, dynamic>> sendAttachment({
    required String recipient,
    required PlatformFile file,
    required String aesAlgorithm,
  }) async {
    final size = await file.length();
    if (size == null || size == 0) {
      throw const ApiException(
          'Could not read that file. Try selecting it again.');
    }
    final uri = baseUri.replace(
        path: '${baseUri.path.replaceFirst(RegExp(r'/$'), '')}/messages/media');
    final request = http.MultipartRequest('POST', uri)
      ..headers['Authorization'] = 'Bearer $token'
      ..fields['recipient'] = recipient
      ..fields['aes_algorithm'] = aesAlgorithm
      ..files.add(http.MultipartFile('file', file.readAsByteStream(), size,
          filename: file.name,
          contentType: MediaType.parse(contentTypeForFilename(file.name))));
    final streamed = await request.send().timeout(const Duration(minutes: 2));
    final response = await http.Response.fromStream(streamed);
    if (response.statusCode < 200 || response.statusCode >= 300) {
      dynamic decoded;
      try {
        decoded = jsonDecode(response.body);
      } on FormatException {
        decoded = null;
      }
      throw ApiException(decoded is Map
          ? decoded['detail']?.toString() ??
              'Upload failed (${response.statusCode})'
          : 'Upload failed (${response.statusCode})');
    }
    final decoded = jsonDecode(response.body);
    return Map<String, dynamic>.from(decoded as Map);
  }

  Future<Uint8List> downloadAttachment(String messageId) async {
    final uri = baseUri.replace(
        path:
            '${baseUri.path.replaceFirst(RegExp(r'/$'), '')}/messages/${Uri.encodeComponent(messageId)}/attachment');
    final response = await _http.get(uri, headers: {
      'Authorization': 'Bearer $token'
    }).timeout(const Duration(minutes: 2));
    if (response.statusCode < 200 || response.statusCode >= 300) {
      throw ApiException(
          'Could not download attachment (${response.statusCode})');
    }
    return response.bodyBytes;
  }

  Uri attachmentUri(String messageId) => baseUri.replace(
        path:
            '${baseUri.path.replaceFirst(RegExp(r'/$'), '')}/messages/${Uri.encodeComponent(messageId)}/attachment',
      );

  Future<WebSocketChannel> connectWebSocket() async {
    final wsUri = baseUri.replace(
      scheme: baseUri.scheme == 'https' ? 'wss' : 'ws',
      path: '/ws',
      query: null,
      fragment: null,
    );
    final channel = WebSocketChannel.connect(wsUri);
    await channel.ready;
    channel.sink.add(jsonEncode({'type': 'auth', 'token': token}));
    return channel;
  }

  Future<Map<String, dynamic>> _request(
    String method,
    String path, {
    Map<String, dynamic>? body,
    Map<String, String>? queryParameters,
    bool authenticated = true,
    Duration timeout = const Duration(seconds: 15),
  }) async {
    final uri = baseUri.replace(
      path: '${baseUri.path.replaceFirst(RegExp(r'/$'), '')}$path',
      queryParameters: queryParameters,
    );
    final headers = <String, String>{'Content-Type': 'application/json'};
    if (authenticated) headers['Authorization'] = 'Bearer $token';
    late http.Response response;
    switch (method) {
      case 'GET':
        response = await _http.get(uri, headers: headers).timeout(timeout);
        break;
      case 'POST':
        response = await _http
            .post(uri, headers: headers, body: jsonEncode(body))
            .timeout(timeout);
        break;
      case 'PUT':
        response = await _http
            .put(uri, headers: headers, body: jsonEncode(body))
            .timeout(timeout);
        break;
      case 'DELETE':
        response = await _http.delete(uri, headers: headers).timeout(timeout);
        break;
      default:
        throw UnsupportedError('Unsupported HTTP method: $method');
    }

    dynamic decoded;
    try {
      decoded = jsonDecode(response.body);
    } on FormatException {
      decoded = null;
    }
    if (response.statusCode < 200 || response.statusCode >= 300) {
      final detail = decoded is Map ? decoded['detail'] : null;
      throw ApiException(
          detail?.toString() ?? 'Server error (${response.statusCode})');
    }
    if (decoded is List) return {'items': decoded};
    if (decoded is Map<String, dynamic>) return decoded;
    throw const ApiException('The server returned an unexpected response.');
  }

  void close() => _http.close();
}

class ApiException implements Exception {
  const ApiException(this.message);
  final String message;

  @override
  String toString() => message;
}
