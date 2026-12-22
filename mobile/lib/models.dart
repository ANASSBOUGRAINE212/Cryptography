class UserProfile {
  const UserProfile({
    required this.username,
    required this.rsaPublicE,
    required this.rsaPublicN,
    this.status = 'none',
    this.online = false,
    this.pinned = false,
  });

  final String username;
  final String rsaPublicE;
  final String rsaPublicN;
  final String status;
  final bool online;
  final bool pinned;

  UserProfile copyWith({bool? online, bool? pinned}) => UserProfile(
        username: username,
        rsaPublicE: rsaPublicE,
        rsaPublicN: rsaPublicN,
        status: status,
        online: online ?? this.online,
        pinned: pinned ?? this.pinned,
      );

  factory UserProfile.fromJson(Map<String, dynamic> json) => UserProfile(
        username: json['username'] as String,
        rsaPublicE: json['rsa_public_e'] as String,
        rsaPublicN: json['rsa_public_n'] as String,
        status: json['status'] as String? ?? 'none',
        online: json['online'] as bool? ?? false,
        pinned: json['pinned'] as bool? ?? false,
      );
}

class ChatGroup {
  const ChatGroup({
    required this.id,
    required this.name,
    required this.owner,
    required this.memberCount,
  });

  final String id;
  final String name;
  final String owner;
  final int memberCount;

  factory ChatGroup.fromJson(Map<String, dynamic> json) => ChatGroup(
        id: json['id'] as String,
        name: json['name'] as String,
        owner: json['owner'] as String,
        memberCount: json['member_count'] as int? ?? 1,
      );
}

class UserSession {
  const UserSession({
    required this.username,
    required this.token,
  });

  final String username;
  final String token;
}

class ChatMessage {
  const ChatMessage({required this.envelope, required this.plaintext});

  final Map<String, dynamic> envelope;
  final String plaintext;

  String get sender => envelope['sender'] as String;
  String get recipient => envelope['recipient'] as String;
  DateTime get createdAt =>
      DateTime.tryParse(envelope['created_at'] as String? ?? '') ??
      DateTime.now();
}
