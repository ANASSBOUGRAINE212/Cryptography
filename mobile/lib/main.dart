import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:gal/gal.dart';
import 'package:pdfrx/pdfrx.dart';
import 'package:video_player/video_player.dart';
import 'package:web_socket_channel/web_socket_channel.dart';

import 'models.dart';
import 'services/api_client.dart';
import 'services/auth_service.dart';
import 'services/identity_store.dart';
import 'services/saved_attachment_store.dart';
import 'theme/app_theme.dart';
import 'utils/media_types.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const CryptoShieldApp());
}

class CryptoShieldApp extends StatelessWidget {
  const CryptoShieldApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'CryptoShield',
      debugShowCheckedModeBanner: false,
      theme: CryptoShieldTheme.light,
      home: const SessionGate(),
    );
  }
}

class SessionGate extends StatefulWidget {
  const SessionGate({super.key});

  @override
  State<SessionGate> createState() => _SessionGateState();
}

class _SessionGateState extends State<SessionGate> {
  final _auth = AuthService();
  UserSession? _session;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _restore();
  }

  Future<void> _restore() async {
    try {
      final session = await _auth.restoreSession();
      if (!mounted) return;
      setState(() {
        _session = session;
        _loading = false;
      });
    } catch (_) {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_loading) {
      return const Scaffold(body: Center(child: CircularProgressIndicator()));
    }
    if (_session == null) {
      return AuthScreen(
          onAuthenticated: (session) => setState(() => _session = session));
    }
    return HomeShell(
      session: _session!,
      onLogout: () async {
        await _auth.logout();
        if (mounted) setState(() => _session = null);
      },
    );
  }
}

class AuthScreen extends StatefulWidget {
  const AuthScreen({required this.onAuthenticated, super.key});
  final ValueChanged<UserSession> onAuthenticated;

  @override
  State<AuthScreen> createState() => _AuthScreenState();
}

class _AuthScreenState extends State<AuthScreen> {
  final _auth = AuthService();
  final _formKey = GlobalKey<FormState>();
  final _username = TextEditingController();
  final _password = TextEditingController();
  bool _registerMode = true;
  bool _busy = false;
  String? _error;

  @override
  void dispose() {
    _username.dispose();
    _password.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    if (!_formKey.currentState!.validate()) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final session = _registerMode
          ? await _auth.register(_username.text.trim(), _password.text)
          : await _auth.login(_username.text.trim(), _password.text);
      widget.onAuthenticated(session);
    } catch (error) {
      setState(() => _error = error.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 440),
            child: ListView(
              padding: const EdgeInsets.fromLTRB(24, 36, 24, 24),
              shrinkWrap: true,
              children: [
                Container(
                  width: 76,
                  height: 76,
                  decoration: BoxDecoration(
                    color: colors.primaryContainer,
                    borderRadius: BorderRadius.circular(26),
                  ),
                  child: Icon(Icons.shield_rounded,
                      size: 38, color: colors.primary),
                ),
                const SizedBox(height: 22),
                Text('CryptoShield',
                    style: Theme.of(context).textTheme.headlineLarge),
                const SizedBox(height: 8),
                Text(
                  _registerMode
                      ? 'Create an account to try the CryptoShield messaging demo.'
                      : 'Sign in to your CryptoShield account.',
                  style: Theme.of(context)
                      .textTheme
                      .bodyLarge
                      ?.copyWith(color: colors.onSurfaceVariant),
                ),
                const SizedBox(height: 28),
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(22),
                    child: Form(
                      key: _formKey,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          Text(
                              _registerMode ? 'Create account' : 'Welcome back',
                              style: Theme.of(context).textTheme.titleLarge),
                          const SizedBox(height: 18),
                          TextFormField(
                            controller: _username,
                            textInputAction: TextInputAction.next,
                            autocorrect: false,
                            decoration: const InputDecoration(
                              labelText: 'Username',
                              prefixIcon: Icon(Icons.person_outline_rounded),
                            ),
                            validator: (value) {
                              final username = value?.trim() ?? '';
                              if (username.length < 3 || username.length > 24) {
                                return 'Use 3 to 24 characters.';
                              }
                              if (!RegExp(r'^[a-zA-Z0-9_.-]+$')
                                  .hasMatch(username)) {
                                return 'Use letters, numbers, dots, dashes or underscores.';
                              }
                              return null;
                            },
                          ),
                          const SizedBox(height: 12),
                          TextFormField(
                            controller: _password,
                            obscureText: true,
                            textInputAction: TextInputAction.done,
                            onFieldSubmitted: (_) => _submit(),
                            decoration: const InputDecoration(
                              labelText: 'Password',
                              prefixIcon: Icon(Icons.lock_outline_rounded),
                            ),
                            validator: (value) {
                              final password = value ?? '';
                              if (_registerMode && password.length < 10) {
                                return 'Use at least 10 characters.';
                              }
                              if (password.isEmpty)
                                return 'Enter your password.';
                              return null;
                            },
                          ),
                          if (_error != null) ...[
                            const SizedBox(height: 14),
                            Text(_error!,
                                style: TextStyle(color: colors.error)),
                          ],
                          const SizedBox(height: 20),
                          FilledButton(
                            onPressed: _busy ? null : _submit,
                            child: Padding(
                              padding: const EdgeInsets.symmetric(vertical: 12),
                              child: _busy
                                  ? const SizedBox.square(
                                      dimension: 20,
                                      child: CircularProgressIndicator(
                                          strokeWidth: 2),
                                    )
                                  : Text(_registerMode
                                      ? 'Create account'
                                      : 'Sign in'),
                            ),
                          ),
                          TextButton(
                            onPressed: _busy
                                ? null
                                : () => setState(() {
                                      _registerMode = !_registerMode;
                                      _error = null;
                                    }),
                            child: Text(_registerMode
                                ? 'Already registered? Sign in'
                                : 'New to CryptoShield? Create an account'),
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
                const SizedBox(height: 18),
                const _InfoBanner(
                  icon: Icons.dns_outlined,
                  title: 'Server-side learning demo',
                  body:
                      'The backend uses the project RSA and AES code, so it receives and can read message text. Use this only with demo messages.',
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

String _profileCipherLabel(Map<String, dynamic> profile, int preferredBits) {
  if ((profile['severity']?.toString() ?? 'normal') == 'normal') {
    return 'AES-128 · CBC';
  }
  return '${profile['aes_algorithm'] ?? 'AES-$preferredBits'} · ${profile['mode'] ?? 'CBC'}';
}

class HomeShell extends StatefulWidget {
  const HomeShell({required this.session, required this.onLogout, super.key});
  final UserSession session;
  final Future<void> Function() onLogout;

  @override
  State<HomeShell> createState() => _HomeShellState();
}

class _HomeShellState extends State<HomeShell> {
  late final ApiClient _api = ApiClient(token: widget.session.token);
  WebSocketChannel? _presenceChannel;
  StreamSubscription<dynamic>? _presenceSubscription;
  final _auth = AuthService();
  int _tab = 0;
  int _aesBits = 128;
  bool _loading = true;
  String? _error;
  String _chatSearch = '';
  String _messageSearch = '';
  Timer? _messageSearchDebounce;
  List<UserProfile> _users = [];
  List<ChatGroup> _groups = [];
  Set<String> _blockedUsers = {};
  Map<String, dynamic> _securityProfile = const {};

  @override
  void initState() {
    super.initState();
    _load();
    _connectPresence();
  }

  @override
  void dispose() {
    _messageSearchDebounce?.cancel();
    _presenceSubscription?.cancel();
    _presenceChannel?.sink.close();
    _api.close();
    super.dispose();
  }

  void _onChatSearchChanged(String value) {
    setState(() => _chatSearch = value);
    _messageSearchDebounce?.cancel();
    _messageSearchDebounce = Timer(const Duration(milliseconds: 350), () {
      if (mounted) setState(() => _messageSearch = value.trim());
    });
  }

  Future<void> _connectPresence() async {
    try {
      final channel = await _api.connectWebSocket();
      if (!mounted) {
        await channel.sink.close();
        return;
      }
      _presenceChannel = channel;
      _presenceSubscription = channel.stream.listen((event) {
        try {
          final update = jsonDecode(event as String) as Map<String, dynamic>;
          if (update['type'] != 'presence' || update['username'] is! String)
            return;
          final username = update['username'] as String;
          setState(() {
            _users = [
              for (final user in _users)
                if (user.username == username)
                  user.copyWith(online: update['online'] == true)
                else
                  user
            ];
          });
        } catch (_) {}
      }, onError: (_) {});
    } catch (_) {}
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final aesBits = await _auth.loadAesBits();
      final results = await Future.wait([
        _api.users(),
        _api.securityStatus(aesBits: aesBits),
        _api.groups(),
        _api.blockedUsers(),
      ]);
      if (!mounted) return;
      setState(() {
        _users = results[0] as List<UserProfile>;
        _aesBits = aesBits;
        _securityProfile = results[1] as Map<String, dynamic>;
        _groups = results[2] as List<ChatGroup>;
        _blockedUsers = results[3] as Set<String>;
        _loading = false;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _error = error.toString();
        _loading = false;
      });
    }
  }

  Future<void> _setAesBits(int bits) async {
    await _auth.saveAesBits(bits);
    try {
      final profile = await _api.securityStatus(aesBits: bits);
      if (mounted) {
        setState(() {
          _aesBits = bits;
          _securityProfile = profile;
        });
      }
    } catch (_) {
      if (mounted) setState(() => _aesBits = bits);
    }
  }

  @override
  Widget build(BuildContext context) {
    final pages = [
      _ChatsPage(
        username: widget.session.username,
        api: _api,
        users: _users,
        loading: _loading,
        error: _error,
        onRefresh: _load,
        search: _chatSearch,
        onSearchChanged: _onChatSearchChanged,
        messageSearch: _messageSearch,
        groups: _groups,
        onOpenGroup: (group) => Navigator.of(context).push(MaterialPageRoute(
          builder: (_) =>
              GroupChatScreen(session: widget.session, group: group, api: _api),
        )),
        onOpenSearchResult: (result) {
          final groupId = result['group_id']?.toString();
          if (groupId != null) {
            final matchingGroups = _groups.where((item) => item.id == groupId);
            if (matchingGroups.isNotEmpty) {
              final group = matchingGroups.first;
              Navigator.of(context).push(MaterialPageRoute(
                builder: (_) => GroupChatScreen(
                    session: widget.session, group: group, api: _api),
              ));
            }
            return;
          }
          final matchingUsers =
              _users.where((item) => item.username == result['conversation']);
          if (matchingUsers.isNotEmpty) {
            final peer = matchingUsers.first;
            Navigator.of(context).push(MaterialPageRoute(
              builder: (_) => ChatScreen(
                  session: widget.session,
                  peer: peer,
                  aesBits: _aesBits,
                  api: _api),
            ));
          }
        },
        onOpenChat: (user) => Navigator.of(context).push(
          MaterialPageRoute(
            builder: (_) => ChatScreen(
              session: widget.session,
              peer: user,
              aesBits: _aesBits,
              api: _api,
            ),
          ),
        ),
      ),
      _ProtectionActivityPage(
        profile: _securityProfile,
        onRefresh: _load,
        onThreatChanged: (severity) async {
          await _api.setThreatSeverity(severity);
          await _load();
        },
      ),
      _SecurityPage(aesBits: _aesBits, profile: _securityProfile),
      _SettingsPage(
        username: widget.session.username,
        aesBits: _aesBits,
        blockedUsers: _blockedUsers,
        onUnblock: (username) async {
          await _api.unblockUser(username);
          await _load();
        },
        onAesBitsChanged: _setAesBits,
        onLogout: widget.onLogout,
      ),
    ];
    return Scaffold(
      // Keep each tab mounted while switching tabs. Rebuilding the body with a
      // different page can tear down inherited widgets while a child still
      // depends on them (the red `dependents.isEmpty` Flutter assertion).
      body: SafeArea(
        child: IndexedStack(
          index: _tab,
          children: pages,
        ),
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tab,
        onDestinationSelected: (index) => setState(() => _tab = index),
        destinations: const [
          NavigationDestination(
              icon: Icon(Icons.chat_bubble_outline_rounded),
              selectedIcon: Icon(Icons.chat_bubble_rounded),
              label: 'Chats'),
          NavigationDestination(
              icon: Icon(Icons.bolt_outlined),
              selectedIcon: Icon(Icons.bolt_rounded),
              label: 'Activity'),
          NavigationDestination(
              icon: Icon(Icons.shield_outlined),
              selectedIcon: Icon(Icons.shield_rounded),
              label: 'Security'),
          NavigationDestination(
              icon: Icon(Icons.settings_outlined),
              selectedIcon: Icon(Icons.settings_rounded),
              label: 'Settings'),
        ],
      ),
    );
  }
}

class _ProtectionActivityPage extends StatelessWidget {
  const _ProtectionActivityPage({
    required this.profile,
    required this.onThreatChanged,
    required this.onRefresh,
  });

  final Map<String, dynamic> profile;
  final Future<void> Function(String severity) onThreatChanged;
  final Future<void> Function() onRefresh;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final severity = profile['severity']?.toString() ?? 'normal';
    final Color accent = switch (severity) {
      'severe' => colors.error,
      'mild' => const Color(0xFFB76E00),
      _ => colors.primary,
    };

    return ListView(
      padding: const EdgeInsets.fromLTRB(20, 16, 20, 28),
      children: [
        Row(
          children: [
            Expanded(
                child: Text('Protection activity',
                    style: Theme.of(context).textTheme.headlineMedium)),
            IconButton(
                onPressed: onRefresh,
                tooltip: 'Refresh threat status',
                icon: const Icon(Icons.refresh_rounded)),
          ],
        ),
        const SizedBox(height: 8),
        Text(
            'The backend selects the encryption profile for each new message and attachment.',
            style: Theme.of(context).textTheme.bodyLarge),
        const SizedBox(height: 20),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(20),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(children: [
                  Icon(Icons.shield_rounded, color: accent, size: 30),
                  const SizedBox(width: 12),
                  Expanded(
                      child: Text(
                          profile['label']?.toString() ??
                              'Checking protection…',
                          style: Theme.of(context).textTheme.titleLarge)),
                  Container(
                    padding:
                        const EdgeInsets.symmetric(horizontal: 10, vertical: 6),
                    decoration: BoxDecoration(
                        color: accent.withValues(alpha: 0.12),
                        borderRadius: BorderRadius.circular(20)),
                    child: Text(severity.toUpperCase(),
                        style: TextStyle(
                            color: accent,
                            fontWeight: FontWeight.bold,
                            fontSize: 11)),
                  ),
                ]),
                const SizedBox(height: 16),
                Text(_profileCipherLabel(profile, 128),
                    style: Theme.of(context)
                        .textTheme
                        .headlineSmall
                        ?.copyWith(color: accent)),
                const SizedBox(height: 8),
                Text(profile['explanation']?.toString() ??
                    'Connect to the backend to view the active profile.'),
                const SizedBox(height: 14),
                const Text(
                    'The selected profile applies to messages sent after the threat level changes. Existing messages keep their original encryption envelope.'),
              ],
            ),
          ),
        ),
        const SizedBox(height: 16),
        Text('Threat response demo',
            style: Theme.of(context).textTheme.titleLarge),
        const SizedBox(height: 6),
        const Text(
            'There is no automatic intrusion detector connected yet. These controls send a demo signal to show how the backend changes profiles.'),
        const SizedBox(height: 12),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(16),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                OutlinedButton.icon(
                  onPressed: () => onThreatChanged('normal'),
                  icon: const Icon(Icons.check_circle_outline_rounded),
                  label: const Text('Clear signal · AES-128 + CBC'),
                ),
                OutlinedButton.icon(
                  onPressed: () => onThreatChanged('mild'),
                  icon: const Icon(Icons.warning_amber_rounded),
                  label:
                      const Text('Simulate mild threat · AES-192 + CBC-CMAC'),
                ),
                FilledButton.tonalIcon(
                  onPressed: () => onThreatChanged('severe'),
                  icon: const Icon(Icons.gpp_bad_outlined),
                  label: const Text('Simulate severe threat · AES-256 + GCM'),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        const _InfoBanner(
          icon: Icons.info_outline_rounded,
          title: 'Why CBC-CMAC for a mild threat?',
          body:
              'CMAC alone does not hide message contents. This profile encrypts with AES-192-CBC and adds a separate AES-CMAC key to authenticate the IV and ciphertext.',
        ),
      ],
    );
  }
}

class _ChatsPage extends StatelessWidget {
  const _ChatsPage({
    required this.username,
    required this.api,
    required this.users,
    required this.loading,
    required this.error,
    required this.onRefresh,
    required this.search,
    required this.onSearchChanged,
    required this.messageSearch,
    required this.groups,
    required this.onOpenChat,
    required this.onOpenGroup,
    required this.onOpenSearchResult,
  });

  final String username;
  final ApiClient api;
  final List<UserProfile> users;
  final bool loading;
  final String? error;
  final Future<void> Function() onRefresh;
  final String search;
  final ValueChanged<String> onSearchChanged;
  final String messageSearch;
  final List<ChatGroup> groups;
  final ValueChanged<UserProfile> onOpenChat;
  final ValueChanged<ChatGroup> onOpenGroup;
  final ValueChanged<Map<String, dynamic>> onOpenSearchResult;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final normalizedSearch = search.trim().toLowerCase();
    final filteredUsers = users
        .where((user) => user.username.toLowerCase().contains(normalizedSearch))
        .toList()
      ..sort((a, b) => (b.pinned ? 1 : 0).compareTo(a.pinned ? 1 : 0));
    final filteredGroups = groups
        .where((group) => group.name.toLowerCase().contains(normalizedSearch))
        .toList();
    return RefreshIndicator(
      onRefresh: onRefresh,
      child: CustomScrollView(
        physics: const AlwaysScrollableScrollPhysics(),
        slivers: [
          SliverAppBar.large(
            title: const Text('Messages'),
            actions: [
              IconButton(
                onPressed: () => _createGroup(context),
                tooltip: 'Create group chat',
                icon: const Icon(Icons.group_add_rounded),
              ),
              IconButton(
                onPressed: () => _showAddContact(context),
                tooltip: 'Add a contact',
                icon: const Icon(Icons.person_add_alt_1_rounded),
              ),
              IconButton(
                  onPressed: onRefresh,
                  tooltip: 'Refresh contacts',
                  icon: const Icon(Icons.refresh_rounded)),
              const SizedBox(width: 8),
            ],
          ),
          SliverPadding(
            padding: const EdgeInsets.fromLTRB(20, 0, 20, 24),
            sliver: SliverList.list(
              children: [
                Text('SIGNED IN AS @$username',
                    style: Theme.of(context).textTheme.labelMedium?.copyWith(
                          color: colors.primary,
                          letterSpacing: 1.2,
                          fontWeight: FontWeight.w700,
                        )),
                const SizedBox(height: 16),
                TextField(
                  onChanged: onSearchChanged,
                  decoration: const InputDecoration(
                    hintText: 'Search people and groups',
                    prefixIcon: Icon(Icons.search_rounded),
                  ),
                ),
                if (messageSearch.length >= 2) ...[
                  const SizedBox(height: 12),
                  Text('Matching messages',
                      style: Theme.of(context).textTheme.titleMedium),
                  FutureBuilder<List<Map<String, dynamic>>>(
                    future: api.searchMessages(messageSearch.length > 100
                        ? messageSearch.substring(0, 100)
                        : messageSearch),
                    builder: (context, snapshot) {
                      if (snapshot.connectionState == ConnectionState.waiting) {
                        return const Padding(
                            padding: EdgeInsets.all(12),
                            child: Center(child: CircularProgressIndicator()));
                      }
                      if (snapshot.hasError)
                        return Text('Message search failed: ${snapshot.error}');
                      final matches = snapshot.data ?? const [];
                      if (matches.isEmpty)
                        return const Padding(
                            padding: EdgeInsets.all(8),
                            child: Text('No matching messages.'));
                      return Column(children: [
                        for (final match in matches.take(8))
                          Card(
                              child: ListTile(
                            leading: const Icon(Icons.search_rounded),
                            title: Text(match['conversation']?.toString() ??
                                'Conversation'),
                            subtitle: Text(
                                '${match['sender']}: ${match['message']}',
                                maxLines: 2,
                                overflow: TextOverflow.ellipsis),
                            onTap: () => onOpenSearchResult(match),
                          )),
                      ]);
                    },
                  ),
                ],
                if (groups.isNotEmpty) ...[
                  const SizedBox(height: 22),
                  Text('Group chats',
                      style: Theme.of(context).textTheme.titleLarge),
                  const SizedBox(height: 8),
                  for (final group in filteredGroups)
                    Card(
                      margin: const EdgeInsets.only(bottom: 8),
                      child: ListTile(
                        leading: CircleAvatar(
                            backgroundColor: colors.secondaryContainer,
                            child: const Icon(Icons.groups_rounded)),
                        title: Text(group.name),
                        subtitle: Text(
                            '${group.memberCount} members · RSA/AES protected'),
                        trailing: const Icon(Icons.chevron_right_rounded),
                        onTap: () => onOpenGroup(group),
                      ),
                    ),
                ],
                const SizedBox(height: 24),
                Text('Contacts and requests',
                    style: Theme.of(context).textTheme.titleLarge),
                const SizedBox(height: 10),
                if (loading)
                  const Padding(
                    padding: EdgeInsets.all(32),
                    child: Center(child: CircularProgressIndicator()),
                  )
                else if (error != null)
                  _RetryCard(message: error!, onRetry: onRefresh)
                else if (filteredUsers.isEmpty)
                  const _EmptyPeopleCard()
                else
                  for (final user in filteredUsers)
                    Card(
                      margin: const EdgeInsets.only(bottom: 9),
                      child: ListTile(
                        contentPadding: const EdgeInsets.symmetric(
                            horizontal: 16, vertical: 6),
                        leading: Stack(clipBehavior: Clip.none, children: [
                          CircleAvatar(
                            backgroundColor: colors.primaryContainer,
                            child: Text(
                                user.username.substring(0, 1).toUpperCase(),
                                style: TextStyle(
                                    color: colors.primary,
                                    fontWeight: FontWeight.bold)),
                          ),
                          if (user.online)
                            Positioned(
                                right: -1,
                                bottom: -1,
                                child: Container(
                                    width: 12,
                                    height: 12,
                                    decoration: BoxDecoration(
                                        color: Colors.green,
                                        shape: BoxShape.circle,
                                        border: Border.all(
                                            color: Colors.white, width: 2)))),
                        ]),
                        title: Text(user.username),
                        subtitle: Text(switch (user.status) {
                          'accepted' => user.online
                              ? 'Online · Encrypted chat'
                              : 'Encrypted chat · AES and RSA-PSS',
                          'incoming' => 'Wants to connect with you',
                          'outgoing' => 'Request sent · waiting for approval',
                          _ => 'Add each other to start a private chat',
                        }),
                        trailing:
                            Row(mainAxisSize: MainAxisSize.min, children: [
                          if (user.status == 'accepted')
                            IconButton(
                              tooltip: user.pinned ? 'Unpin chat' : 'Pin chat',
                              icon: Icon(user.pinned
                                  ? Icons.push_pin_rounded
                                  : Icons.push_pin_outlined),
                              onPressed: () async {
                                try {
                                  if (user.pinned) {
                                    await api.unpinChat(user.username);
                                  } else {
                                    await api.pinChat(user.username);
                                  }
                                  await onRefresh();
                                } catch (error) {
                                  _showNotice(context, error.toString());
                                }
                              },
                            ),
                          PopupMenuButton<String>(
                            tooltip: 'Contact options',
                            onSelected: (action) =>
                                _userAction(context, user, action),
                            itemBuilder: (_) => const [
                              PopupMenuItem(
                                  value: 'report',
                                  child: Text('Report account')),
                              PopupMenuItem(
                                  value: 'block', child: Text('Block account')),
                            ],
                          ),
                          if (user.status == 'accepted')
                            const Icon(Icons.chevron_right_rounded),
                          if (user.status == 'incoming')
                            FilledButton.tonal(
                                onPressed: () async {
                                  try {
                                    await api.acceptContact(user.username);
                                    await onRefresh();
                                  } catch (error) {
                                    _showNotice(context, error.toString());
                                  }
                                },
                                child: const Text('Accept')),
                          if (user.status == 'outgoing')
                            const Icon(Icons.hourglass_top_rounded),
                          if (user.status == 'none')
                            IconButton(
                                tooltip: 'Send contact request',
                                onPressed: () async {
                                  try {
                                    await api.sendFriendRequest(user.username);
                                    await onRefresh();
                                  } catch (error) {
                                    _showNotice(context, error.toString());
                                  }
                                },
                                icon:
                                    const Icon(Icons.person_add_alt_1_rounded)),
                        ]),
                        onTap: user.status == 'accepted'
                            ? () => onOpenChat(user)
                            : null,
                      ),
                    ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Future<void> _createGroup(BuildContext context) async {
    final name = TextEditingController();
    final members = TextEditingController();
    final confirmed = await showDialog<bool>(
        context: context,
        builder: (dialogContext) => AlertDialog(
              title: const Text('Create a group'),
              content: Column(mainAxisSize: MainAxisSize.min, children: [
                TextField(
                    controller: name,
                    decoration: const InputDecoration(labelText: 'Group name')),
                const SizedBox(height: 10),
                TextField(
                    controller: members,
                    decoration: const InputDecoration(
                        labelText: 'Contact usernames',
                        helperText: 'Separate with commas')),
              ]),
              actions: [
                TextButton(
                    onPressed: () => Navigator.pop(dialogContext, false),
                    child: const Text('Cancel')),
                FilledButton(
                    onPressed: () => Navigator.pop(dialogContext, true),
                    child: const Text('Create')),
              ],
            ));
    if (confirmed != true) return;
    try {
      final usernames = members.text
          .split(',')
          .map((value) => value.trim())
          .where((value) => value.isNotEmpty)
          .toList();
      await api.createGroup(name.text.trim(), usernames);
      await onRefresh();
      if (context.mounted) _showNotice(context, 'Group created');
    } catch (error) {
      if (context.mounted) _showNotice(context, error.toString());
    }
  }

  Future<void> _userAction(
      BuildContext context, UserProfile user, String action) async {
    if (action == 'block') {
      final confirm = await showDialog<bool>(
          context: context,
          builder: (dialogContext) => AlertDialog(
                title: Text('Block @${user.username}?'),
                content: const Text(
                    'This prevents contact requests and messages. You can unblock them in Settings.'),
                actions: [
                  TextButton(
                      onPressed: () => Navigator.pop(dialogContext, false),
                      child: const Text('Cancel')),
                  FilledButton(
                      onPressed: () => Navigator.pop(dialogContext, true),
                      child: const Text('Block'))
                ],
              ));
      if (confirm != true) return;
      try {
        await api.blockUser(user.username);
        await onRefresh();
      } catch (error) {
        if (context.mounted) _showNotice(context, error.toString());
      }
      return;
    }
    var reason = '';
    final result = await showDialog<String>(
        context: context,
        builder: (dialogContext) => AlertDialog(
              title: Text('Report @${user.username}'),
              content: TextField(
                  maxLines: 3,
                  maxLength: 500,
                  onChanged: (value) => reason = value,
                  decoration: const InputDecoration(
                      labelText: 'Why are you reporting this account?')),
              actions: [
                TextButton(
                    onPressed: () => Navigator.pop(dialogContext),
                    child: const Text('Cancel')),
                FilledButton(
                    onPressed: () =>
                        Navigator.pop(dialogContext, reason.trim()),
                    child: const Text('Send report'))
              ],
            ));
    if (result == null || result.trim().length < 3) return;
    try {
      await api.reportUser(user.username, result.trim());
      if (context.mounted) _showNotice(context, 'Report submitted');
    } catch (error) {
      if (context.mounted) _showNotice(context, error.toString());
    }
  }

  Future<void> _showAddContact(BuildContext context) async {
    var enteredUsername = '';
    final username = await showDialog<String>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: const Text('Add a contact'),
        content: TextField(
          autocorrect: false,
          textInputAction: TextInputAction.send,
          decoration: const InputDecoration(
              labelText: 'Username',
              prefixIcon: Icon(Icons.person_search_rounded)),
          onChanged: (value) => enteredUsername = value,
          onSubmitted: (value) => Navigator.of(dialogContext).pop(value.trim()),
        ),
        actions: [
          TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(),
              child: const Text('Cancel')),
          FilledButton(
              onPressed: () =>
                  Navigator.of(dialogContext).pop(enteredUsername.trim()),
              child: const Text('Send request')),
        ],
      ),
    );
    if (username == null || username.isEmpty) return;
    try {
      await api.sendFriendRequest(username);
      await onRefresh();
      if (context.mounted) _showNotice(context, 'Request sent to @$username');
    } catch (error) {
      if (context.mounted) _showNotice(context, error.toString());
    }
  }

  void _showNotice(BuildContext context, String message) {
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(message)));
  }
}

class ChatScreen extends StatefulWidget {
  const ChatScreen({
    required this.session,
    required this.peer,
    required this.aesBits,
    required this.api,
    super.key,
  });

  final UserSession session;
  final UserProfile peer;
  final int aesBits;
  final ApiClient api;

  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final _composer = TextEditingController();
  final _scrollController = ScrollController();
  final List<ChatMessage> _messages = [];
  WebSocketChannel? _channel;
  StreamSubscription<dynamic>? _socketSubscription;
  bool _loading = true;
  bool _sending = false;
  bool _peerTyping = false;
  bool _peerOnline = false;
  bool _typingSent = false;
  Timer? _typingTimer;
  Timer? _peerTypingTimer;
  String? _error;
  Map<String, dynamic> _profile = const {};

  @override
  void initState() {
    super.initState();
    _peerOnline = widget.peer.online;
    _loadMessages();
    _connectSocket();
  }

  @override
  void dispose() {
    _socketSubscription?.cancel();
    _channel?.sink.close();
    _typingTimer?.cancel();
    _peerTypingTimer?.cancel();
    _composer.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  Future<void> _connectSocket() async {
    try {
      final channel = await widget.api.connectWebSocket();
      if (!mounted) {
        await channel.sink.close();
        return;
      }
      _channel = channel;
      _socketSubscription = channel.stream.listen((event) {
        try {
          final message = jsonDecode(event as String) as Map<String, dynamic>;
          if (message['type'] == 'new_message' &&
              message['sender'] == widget.peer.username) {
            _loadMessages();
          } else if (message['type'] == 'typing' &&
              message['username'] == widget.peer.username) {
            setState(() => _peerTyping = message['is_typing'] == true);
            _peerTypingTimer?.cancel();
            if (_peerTyping) {
              _peerTypingTimer = Timer(const Duration(seconds: 4), () {
                if (mounted) setState(() => _peerTyping = false);
              });
            }
          } else if (message['type'] == 'presence' &&
              message['username'] == widget.peer.username) {
            setState(() => _peerOnline = message['online'] == true);
          } else if (message['type'] == 'receipt' ||
              message['type'] == 'message_edited' ||
              message['type'] == 'message_deleted') {
            _loadMessages();
          }
        } catch (_) {
          // Ignore malformed notifications; message history is fetched over HTTPS.
        }
      }, onError: (_) {});
    } catch (_) {
      // The chat can still refresh manually and send using HTTPS if WS is unavailable.
    }
  }

  Future<void> _loadMessages() async {
    try {
      final results = await Future.wait([
        widget.api.messages(widget.peer.username),
        widget.api.securityStatus(aesBits: widget.aesBits),
      ]);
      final envelopes = results[0] as List<Map<String, dynamic>>;
      final decrypted = envelopes
          .map((envelope) => ChatMessage(
                envelope: envelope,
                plaintext:
                    envelope['plaintext'] as String? ?? 'Message unavailable',
              ))
          .toList();
      if (!mounted) return;
      setState(() {
        _messages
          ..clear()
          ..addAll(decrypted);
        _loading = false;
        _error = null;
        _profile = results[1] as Map<String, dynamic>;
      });
      await widget.api.markRead(widget.peer.username);
      _scrollToLatest();
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _error = error.toString();
      });
    }
  }

  Future<void> _send() async {
    final text = _composer.text.trim();
    if (text.isEmpty || _sending) return;
    _sendTyping(false);
    setState(() => _sending = true);
    try {
      final profile = await widget.api.sendMessage(
        recipient: widget.peer.username,
        message: text,
        aesAlgorithm: 'AES-${widget.aesBits}',
      );
      _composer.clear();
      if (mounted) setState(() => _profile = profile);
      await _loadMessages();
    } catch (error) {
      if (mounted) {
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('Could not send: $error')));
      }
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  void _sendTyping([bool typing = true]) {
    final channel = _channel;
    if (channel == null) return;
    if (typing && !_typingSent) {
      channel.sink.add(jsonEncode({
        'type': 'typing',
        'recipient': widget.peer.username,
        'is_typing': true
      }));
      _typingSent = true;
    }
    _typingTimer?.cancel();
    if (!typing) {
      if (_typingSent)
        channel.sink.add(jsonEncode({
          'type': 'typing',
          'recipient': widget.peer.username,
          'is_typing': false
        }));
      _typingSent = false;
      return;
    }
    _typingTimer = Timer(const Duration(seconds: 3), () => _sendTyping(false));
  }

  Future<void> _messageActions(ChatMessage message, bool isMine) async {
    final deleted = message.envelope['deleted'] == true;
    final editable =
        isMine && !deleted && message.envelope['kind'] != 'attachment';
    final hasHistory = (message.envelope['edit_count'] as int? ?? 0) > 0;
    if (!editable && !hasHistory) return;
    final action = await showModalBottomSheet<String>(
        context: context,
        builder: (context) => SafeArea(
              child: Column(mainAxisSize: MainAxisSize.min, children: [
                if (editable)
                  ListTile(
                      leading: const Icon(Icons.edit_outlined),
                      title: const Text('Edit message'),
                      onTap: () => Navigator.pop(context, 'edit')),
                if (hasHistory)
                  ListTile(
                      leading: const Icon(Icons.history_rounded),
                      title: const Text('View edit history'),
                      onTap: () => Navigator.pop(context, 'history')),
                if (isMine && !deleted)
                  ListTile(
                      leading: const Icon(Icons.delete_outline_rounded),
                      title: const Text('Delete for everyone'),
                      onTap: () => Navigator.pop(context, 'delete')),
              ]),
            ));
    if (action == 'edit') {
      final controller = TextEditingController(text: message.plaintext);
      final replacement = await showDialog<String>(
          context: context,
          builder: (context) => AlertDialog(
                title: const Text('Edit message'),
                content: TextField(
                    controller: controller,
                    autofocus: true,
                    maxLength: 2000,
                    maxLines: 4),
                actions: [
                  TextButton(
                      onPressed: () => Navigator.pop(context),
                      child: const Text('Cancel')),
                  FilledButton(
                      onPressed: () =>
                          Navigator.pop(context, controller.text.trim()),
                      child: const Text('Save'))
                ],
              ));
      if (replacement == null || replacement.isEmpty) return;
      try {
        await widget.api
            .editMessage(message.envelope['id'].toString(), replacement);
        await _loadMessages();
      } catch (error) {
        if (mounted)
          ScaffoldMessenger.of(context)
              .showSnackBar(SnackBar(content: Text('$error')));
      }
    } else if (action == 'delete') {
      try {
        await widget.api.deleteMessage(message.envelope['id'].toString());
        await _loadMessages();
      } catch (error) {
        if (mounted)
          ScaffoldMessenger.of(context)
              .showSnackBar(SnackBar(content: Text('$error')));
      }
    } else if (action == 'history') {
      try {
        final versions =
            await widget.api.messageVersions(message.envelope['id'].toString());
        if (!mounted) return;
        await showDialog<void>(
            context: context,
            builder: (context) => AlertDialog(
                  title: const Text('Edit history'),
                  content: SizedBox(
                      width: 420,
                      child: versions.isEmpty
                          ? const Text('No earlier versions.')
                          : ListView(
                              shrinkWrap: true,
                              children: [
                                for (final version in versions)
                                  ListTile(
                                    title: Text(
                                        version['message']?.toString() ?? ''),
                                    subtitle: Text(
                                        'Previous version · ${version['edited_at'] ?? ''}'),
                                  )
                              ],
                            )),
                  actions: [
                    TextButton(
                        onPressed: () => Navigator.pop(context),
                        child: const Text('Close'))
                  ],
                ));
      } catch (error) {
        if (mounted)
          ScaffoldMessenger.of(context)
              .showSnackBar(SnackBar(content: Text('$error')));
      }
    }
  }

  Future<void> _pickAndSendAttachment() async {
    if (_sending) return;
    try {
      final file = await FilePicker.pickFile(type: FileType.any);
      if (file == null) return;
      final fileSize = file.lengthSync() ?? await file.length();
      if (fileSize == null) {
        throw Exception(
            'Could not read the file size. Try selecting it again.');
      }
      if (fileSize > 5 * 1024 * 1024) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
              content: Text('Files can be up to 5 MB in this learning demo.')),
        );
        return;
      }
      setState(() => _sending = true);
      final profile = await widget.api.sendAttachment(
        recipient: widget.peer.username,
        file: file,
        aesAlgorithm: 'AES-${widget.aesBits}',
      );
      if (mounted) setState(() => _profile = profile);
      await _loadMessages();
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text('${file.name} sent securely')));
      }
    } catch (error) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text('Could not send file: $error')));
      }
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  void _scrollToLatest() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_scrollController.hasClients) {
        _scrollController.animateTo(
          _scrollController.position.maxScrollExtent,
          duration: const Duration(milliseconds: 220),
          curve: Curves.easeOut,
        );
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(
        title: Row(
          children: [
            CircleAvatar(
              radius: 18,
              backgroundColor: colors.primaryContainer,
              child: Text(widget.peer.username.substring(0, 1).toUpperCase()),
            ),
            const SizedBox(width: 12),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(widget.peer.username,
                      style: Theme.of(context).textTheme.titleMedium),
                  Text(
                      _peerTyping
                          ? 'Typing…'
                          : '${_peerOnline ? 'Online · ' : ''}${_profileCipherLabel(_profile, widget.aesBits)} · RSA-PSS',
                      style: Theme.of(context).textTheme.labelSmall),
                ],
              ),
            ),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Keys and certificates',
            icon: const Icon(Icons.verified_user_outlined),
            onPressed: () => Navigator.of(context).push(MaterialPageRoute(
              builder: (_) => ContactSecurityScreen(
                  api: widget.api, username: widget.peer.username),
            )),
          ),
          IconButton(
              onPressed: _loadMessages,
              tooltip: 'Refresh',
              icon: const Icon(Icons.refresh_rounded)),
        ],
      ),
      body: Column(
        children: [
          if (_error != null)
            MaterialBanner(
              content: Text(_error!),
              actions: [
                TextButton(onPressed: _loadMessages, child: const Text('Retry'))
              ],
            ),
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : _messages.isEmpty
                    ? const Center(child: _EmptyChatNotice())
                    : ListView.builder(
                        controller: _scrollController,
                        padding: const EdgeInsets.fromLTRB(16, 12, 16, 20),
                        itemCount: _messages.length,
                        itemBuilder: (context, index) {
                          final message = _messages[index];
                          final isMine =
                              message.sender == widget.session.username;
                          final failed = message.plaintext
                              .startsWith('Could not verify or decrypt');
                          return Align(
                            alignment: isMine
                                ? Alignment.centerRight
                                : Alignment.centerLeft,
                            child: GestureDetector(
                              onLongPress: () =>
                                  _messageActions(message, isMine),
                              child: Container(
                                constraints:
                                    const BoxConstraints(maxWidth: 320),
                                margin: const EdgeInsets.only(bottom: 10),
                                padding:
                                    const EdgeInsets.fromLTRB(14, 10, 14, 8),
                                decoration: BoxDecoration(
                                  color: failed
                                      ? colors.errorContainer
                                      : isMine
                                          ? colors.primary
                                          : Colors.white,
                                  borderRadius: BorderRadius.only(
                                    topLeft: const Radius.circular(18),
                                    topRight: const Radius.circular(18),
                                    bottomLeft:
                                        Radius.circular(isMine ? 18 : 5),
                                    bottomRight:
                                        Radius.circular(isMine ? 5 : 18),
                                  ),
                                ),
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.end,
                                  children: [
                                    if (message.envelope['kind'] ==
                                        'attachment')
                                      _AttachmentBubble(
                                          api: widget.api,
                                          envelope: message.envelope)
                                    else
                                      Align(
                                        alignment: Alignment.centerLeft,
                                        child: Text(
                                          message.plaintext,
                                          style: TextStyle(
                                            color: failed
                                                ? colors.onErrorContainer
                                                : isMine
                                                    ? Colors.white
                                                    : colors.onSurface,
                                          ),
                                        ),
                                      ),
                                    const SizedBox(height: 4),
                                    Row(
                                        mainAxisSize: MainAxisSize.min,
                                        children: [
                                          if (message.envelope['edited'] ==
                                              true)
                                            Text('edited · ',
                                                style: TextStyle(
                                                    fontSize: 10,
                                                    color: isMine
                                                        ? Colors.white70
                                                        : colors
                                                            .onSurfaceVariant)),
                                          Text(
                                            TimeOfDay.fromDateTime(
                                                    message.createdAt.toLocal())
                                                .format(context),
                                            style: TextStyle(
                                                fontSize: 10,
                                                color: isMine
                                                    ? Colors.white70
                                                    : colors.onSurfaceVariant),
                                          ),
                                          if (isMine) ...[
                                            const SizedBox(width: 4),
                                            Tooltip(
                                              message: switch (message.envelope[
                                                  'delivery_status']) {
                                                'read' => 'Read',
                                                'delivered' => 'Delivered',
                                                _ => 'Sent',
                                              },
                                              child: Icon(
                                                message.envelope[
                                                            'delivery_status'] ==
                                                        'sent'
                                                    ? Icons.done_rounded
                                                    : Icons.done_all_rounded,
                                                size: 14,
                                                color: message.envelope[
                                                            'delivery_status'] ==
                                                        'read'
                                                    ? Colors.lightBlueAccent
                                                    : Colors.white70,
                                              ),
                                            ),
                                          ],
                                        ]),
                                  ],
                                ),
                              ),
                            ),
                          );
                        },
                      ),
          ),
          SafeArea(
            top: false,
            child: Padding(
              padding: const EdgeInsets.fromLTRB(12, 8, 12, 8),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Align(
                    alignment: Alignment.centerLeft,
                    child: Text(
                      'Automatic protection: ${_profile['label'] ?? 'Normal'} · ${_profileCipherLabel(_profile, widget.aesBits)}',
                      style: Theme.of(context).textTheme.labelMedium,
                    ),
                  ),
                  Row(
                    crossAxisAlignment: CrossAxisAlignment.end,
                    children: [
                      IconButton(
                        onPressed: _sending ? null : _pickAndSendAttachment,
                        tooltip: 'Send a photo, video, or file (up to 5 MB)',
                        icon: const Icon(Icons.attach_file_rounded),
                      ),
                      Expanded(
                        child: TextField(
                          controller: _composer,
                          minLines: 1,
                          maxLines: 5,
                          textCapitalization: TextCapitalization.sentences,
                          decoration: const InputDecoration(
                              hintText: 'Write a message'),
                          onChanged: (_) => _sendTyping(),
                          onSubmitted: (_) => _send(),
                        ),
                      ),
                      const SizedBox(width: 8),
                      IconButton.filled(
                        onPressed: _sending ? null : _send,
                        icon: _sending
                            ? const SizedBox.square(
                                dimension: 18,
                                child:
                                    CircularProgressIndicator(strokeWidth: 2))
                            : const Icon(Icons.send_rounded),
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class ContactSecurityScreen extends StatefulWidget {
  const ContactSecurityScreen(
      {required this.api, required this.username, super.key});
  final ApiClient api;
  final String username;

  @override
  State<ContactSecurityScreen> createState() => _ContactSecurityScreenState();
}

class GroupChatScreen extends StatefulWidget {
  const GroupChatScreen(
      {required this.session,
      required this.group,
      required this.api,
      super.key});
  final UserSession session;
  final ChatGroup group;
  final ApiClient api;

  @override
  State<GroupChatScreen> createState() => _GroupChatScreenState();
}

class _GroupChatScreenState extends State<GroupChatScreen> {
  final _composer = TextEditingController();
  final _messages = <Map<String, dynamic>>[];
  WebSocketChannel? _channel;
  StreamSubscription<dynamic>? _subscription;
  bool _loading = true;
  bool _sending = false;
  late int _memberCount;

  @override
  void initState() {
    super.initState();
    _memberCount = widget.group.memberCount;
    _load();
    _connect();
  }

  @override
  void dispose() {
    _subscription?.cancel();
    _channel?.sink.close();
    _composer.dispose();
    super.dispose();
  }

  Future<void> _connect() async {
    try {
      final channel = await widget.api.connectWebSocket();
      if (!mounted) {
        await channel.sink.close();
        return;
      }
      _channel = channel;
      _subscription = channel.stream.listen((event) {
        try {
          final update = jsonDecode(event as String) as Map<String, dynamic>;
          if (update['group_id'] != widget.group.id) return;
          if (update['type'] == 'group_removed') {
            if (mounted) {
              ScaffoldMessenger.of(context).showSnackBar(const SnackBar(
                  content: Text('You were removed from this group.')));
              Navigator.of(context).pop();
            }
          } else if (update['type'] == 'new_message' ||
              update['type'] == 'group_updated') {
            _load();
          }
        } catch (_) {}
      }, onError: (_) {});
    } catch (_) {}
  }

  Future<void> _load() async {
    try {
      final results = await Future.wait([
        widget.api.groupMessages(widget.group.id),
        widget.api.groupMembers(widget.group.id),
      ]);
      final messages = results[0];
      final members = results[1];
      if (!mounted) return;
      setState(() {
        _messages
          ..clear()
          ..addAll(messages);
        _memberCount = members.length;
        _loading = false;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() => _loading = false);
      ScaffoldMessenger.of(context)
          .showSnackBar(SnackBar(content: Text('$error')));
    }
  }

  Future<void> _send() async {
    final text = _composer.text.trim();
    if (text.isEmpty || _sending) return;
    setState(() => _sending = true);
    try {
      await widget.api.sendGroupMessage(widget.group.id, text);
      _composer.clear();
      await _load();
    } catch (error) {
      if (mounted)
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('Could not send: $error')));
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  Future<void> _inviteMember() async {
    final controller = TextEditingController();
    final username = await showDialog<String>(
        context: context,
        builder: (context) => AlertDialog(
              title: const Text('Invite a contact'),
              content: TextField(
                  controller: controller,
                  decoration: const InputDecoration(labelText: 'Username')),
              actions: [
                TextButton(
                    onPressed: () => Navigator.pop(context),
                    child: const Text('Cancel')),
                FilledButton(
                    onPressed: () =>
                        Navigator.pop(context, controller.text.trim()),
                    child: const Text('Invite'))
              ],
            ));
    if (username == null || username.isEmpty) return;
    try {
      await widget.api.addGroupMember(widget.group.id, username);
      if (mounted) setState(() => _memberCount++);
      await _load();
    } catch (error) {
      if (mounted)
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('$error')));
    }
  }

  Future<void> _showMembers() async {
    try {
      final members = await widget.api.groupMembers(widget.group.id);
      if (!mounted) return;
      await showDialog<void>(
          context: context,
          builder: (context) => AlertDialog(
                title: const Text('Group members and roles'),
                content: SizedBox(
                    width: 360,
                    child: ListView(shrinkWrap: true, children: [
                      for (final member in members)
                        ListTile(
                          leading: Icon(member['role'] == 'admin'
                              ? Icons.admin_panel_settings_outlined
                              : Icons.person_outline),
                          title: Text(member['username']?.toString() ?? ''),
                          subtitle:
                              Text(member['role']?.toString() ?? 'member'),
                          trailing: widget.group.owner ==
                                      widget.session.username &&
                                  member['username'] != widget.group.owner
                              ? IconButton(
                                  tooltip: 'Remove member',
                                  icon:
                                      const Icon(Icons.person_remove_outlined),
                                  onPressed: () async {
                                    await widget.api.removeGroupMember(
                                        widget.group.id,
                                        member['username'].toString());
                                    if (context.mounted) Navigator.pop(context);
                                    await _showMembers();
                                  },
                                )
                              : null,
                        ),
                    ])),
                actions: [
                  TextButton(
                      onPressed: () => Navigator.pop(context),
                      child: const Text('Close'))
                ],
              ));
    } catch (error) {
      if (mounted)
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('$error')));
    }
  }

  Future<void> _leaveGroup() async {
    final leave = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
              title: const Text('Leave this group?'),
              content: const Text('You will stop receiving group messages.'),
              actions: [
                TextButton(
                    onPressed: () => Navigator.pop(context, false),
                    child: const Text('Cancel')),
                FilledButton(
                    onPressed: () => Navigator.pop(context, true),
                    child: const Text('Leave'))
              ],
            ));
    if (leave != true) return;
    try {
      await widget.api
          .removeGroupMember(widget.group.id, widget.session.username);
      if (mounted) Navigator.pop(context);
    } catch (error) {
      if (mounted)
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('$error')));
    }
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(
          title:
              Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(widget.group.name),
            Text(
                '${widget.group.owner == widget.session.username ? 'Admin' : 'Member'} · $_memberCount members',
                style: Theme.of(context).textTheme.labelSmall),
          ]),
          actions: [
            IconButton(
                onPressed: _showMembers,
                tooltip: 'Members and roles',
                icon: const Icon(Icons.group_outlined)),
            if (widget.group.owner == widget.session.username)
              IconButton(
                  onPressed: _inviteMember,
                  tooltip: 'Invite contact',
                  icon: const Icon(Icons.person_add_alt_1_rounded)),
            if (widget.group.owner != widget.session.username)
              IconButton(
                  onPressed: _leaveGroup,
                  tooltip: 'Leave group',
                  icon: const Icon(Icons.logout_rounded)),
            IconButton(
                onPressed: _load,
                tooltip: 'Refresh',
                icon: const Icon(Icons.refresh_rounded)),
          ]),
      body: Column(children: [
        Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : _messages.isEmpty
                    ? const Center(child: _EmptyChatNotice())
                    : ListView.builder(
                        itemCount: _messages.length,
                        padding: const EdgeInsets.all(14),
                        itemBuilder: (context, index) {
                          final message = _messages[index];
                          final mine =
                              message['sender'] == widget.session.username;
                          return Align(
                            alignment: mine
                                ? Alignment.centerRight
                                : Alignment.centerLeft,
                            child: Container(
                              margin: const EdgeInsets.only(bottom: 8),
                              padding: const EdgeInsets.all(12),
                              constraints: const BoxConstraints(maxWidth: 320),
                              decoration: BoxDecoration(
                                  color: mine ? colors.primary : Colors.white,
                                  borderRadius: BorderRadius.circular(16)),
                              child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    if (!mine)
                                      Text(message['sender']?.toString() ?? '',
                                          style: TextStyle(
                                              color: colors.primary,
                                              fontWeight: FontWeight.bold)),
                                    Text(message['plaintext']?.toString() ?? '',
                                        style: TextStyle(
                                            color: mine
                                                ? Colors.white
                                                : colors.onSurface)),
                                    Text(
                                        message['delivery_status']
                                                ?.toString() ??
                                            '',
                                        style: TextStyle(
                                            fontSize: 10,
                                            color: mine
                                                ? Colors.white70
                                                : colors.onSurfaceVariant)),
                                  ]),
                            ),
                          );
                        })),
        SafeArea(
            top: false,
            child: Padding(
                padding: const EdgeInsets.all(10),
                child: Row(children: [
                  Expanded(
                      child: TextField(
                          controller: _composer,
                          minLines: 1,
                          maxLines: 4,
                          decoration: const InputDecoration(
                              hintText: 'Message the group'),
                          onSubmitted: (_) => _send())),
                  const SizedBox(width: 8),
                  IconButton.filled(
                      onPressed: _sending ? null : _send,
                      icon: _sending
                          ? const SizedBox.square(
                              dimension: 18,
                              child: CircularProgressIndicator(strokeWidth: 2))
                          : const Icon(Icons.send_rounded)),
                ]))),
      ]),
    );
  }
}

class _ContactSecurityScreenState extends State<ContactSecurityScreen> {
  final _identityStore = IdentityStore();
  Map<String, dynamic>? _contactKey;
  Map<String, dynamic>? _serverCertificate;
  String? _trustedFingerprint;
  String? _error;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    try {
      final key = await widget.api.contactKeys(widget.username);
      final certificate = await widget.api.serverCertificate();
      final trusted = await _identityStore.trustedFingerprint(widget.username);
      if (!mounted) return;
      setState(() {
        _contactKey = key;
        _serverCertificate = certificate;
        _trustedFingerprint = trusted;
        _loading = false;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _error = error.toString();
        _loading = false;
      });
    }
  }

  Future<void> _trustKey() async {
    final fingerprint = _contactKey?['fingerprint']?.toString();
    if (fingerprint == null) return;
    await _identityStore.trustFingerprint(widget.username, fingerprint);
    if (mounted) setState(() => _trustedFingerprint = fingerprint);
  }

  @override
  Widget build(BuildContext context) {
    final fingerprint = _contactKey?['fingerprint']?.toString();
    final changed =
        _trustedFingerprint != null && fingerprint != _trustedFingerprint;
    return Scaffold(
      appBar: AppBar(title: const Text('Keys and certificates')),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : ListView(padding: const EdgeInsets.all(20), children: [
              if (_error != null) _RetryCard(message: _error!, onRetry: _load),
              Text('Contact identity',
                  style: Theme.of(context).textTheme.titleLarge),
              const SizedBox(height: 8),
              Card(
                  child: Padding(
                      padding: const EdgeInsets.all(16),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                              '@${widget.username} · ${_contactKey?['algorithm'] ?? 'RSA key'}'),
                          const SizedBox(height: 12),
                          const Text(
                              'RSA public-key fingerprint. Compare this with your contact over another trusted channel before trusting it.'),
                          const SizedBox(height: 10),
                          SelectableText(fingerprint ?? 'Unavailable',
                              style: Theme.of(context).textTheme.labelSmall),
                          const SizedBox(height: 10),
                          if (changed)
                            const Text(
                                'WARNING: This contact key changed after you trusted it.',
                                style: TextStyle(
                                    color: Colors.red,
                                    fontWeight: FontWeight.bold)),
                          if (_trustedFingerprint == fingerprint && !changed)
                            const Text(
                                'This fingerprint is trusted on this device.',
                                style: TextStyle(color: Colors.green)),
                          Align(
                              alignment: Alignment.centerRight,
                              child: FilledButton.tonal(
                                  onPressed:
                                      fingerprint == null ? null : _trustKey,
                                  child: Text(changed
                                      ? 'Trust replacement key'
                                      : 'Verify and trust key'))),
                        ],
                      ))),
              const SizedBox(height: 18),
              Text('TLS server certificate',
                  style: Theme.of(context).textTheme.titleLarge),
              const SizedBox(height: 8),
              Card(
                  child: Padding(
                      padding: const EdgeInsets.all(16),
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                              'Subject: ${_serverCertificate?['subject'] ?? 'Unavailable'}'),
                          Text(
                              'Algorithm: ${_serverCertificate?['algorithm'] ?? 'Unavailable'}'),
                          const SizedBox(height: 8),
                          SelectableText(_serverCertificate?['fingerprint']
                                  ?.toString() ??
                              'No server certificate fingerprint available'),
                          const SizedBox(height: 8),
                          Text(_serverCertificate?['self_signature_valid'] ==
                                  true
                              ? 'Certificate self-signature verified by the backend.'
                              : 'The app uses local HTTP in this demo; this certificate is not currently used for phone transport.'),
                          const SizedBox(height: 6),
                          const Text(
                              'The phone currently connects over HTTP, so this demo certificate does not protect the mobile connection.'),
                        ],
                      ))),
            ]),
    );
  }
}

class _AttachmentBubble extends StatefulWidget {
  const _AttachmentBubble({required this.api, required this.envelope});
  final ApiClient api;
  final Map<String, dynamic> envelope;

  @override
  State<_AttachmentBubble> createState() => _AttachmentBubbleState();
}

class _AttachmentBubbleState extends State<_AttachmentBubble> {
  VideoPlayerController? _videoController;
  Future<void>? _videoReady;
  Future<Uint8List>? _imageBytes;
  bool _downloading = false;
  bool _savedOnDevice = false;
  Uint8List? _documentBytes;
  final SavedAttachmentStore _savedAttachments = SavedAttachmentStore();

  Map<String, dynamic> get _details => Map<String, dynamic>.from(
      widget.envelope['attachment'] as Map? ?? const {});
  String get _contentType {
    final storedType = _details['content_type']?.toString() ?? '';
    if (storedType.isNotEmpty && storedType != 'application/octet-stream') {
      return storedType;
    }
    // Older uploads may have lost MIME metadata in Android's picker.
    return contentTypeForFilename(_details['filename']?.toString() ?? '');
  }

  bool get _isPdf =>
      _contentType == 'application/pdf' ||
      (_details['filename']?.toString().toLowerCase().endsWith('.pdf') ??
          false);

  @override
  void initState() {
    super.initState();
    _restoreSavedState();
    if (_contentType.startsWith('image/')) {
      _imageBytes =
          widget.api.downloadAttachment(widget.envelope['id'].toString());
    }
    if (_contentType.startsWith('video/')) {
      _videoController = VideoPlayerController.networkUrl(
        widget.api.attachmentUri(widget.envelope['id'].toString()),
        httpHeaders: {'Authorization': 'Bearer ${widget.api.token}'},
      );
      _videoReady = _videoController!.initialize();
    }
  }

  Future<void> _restoreSavedState() async {
    try {
      final saved = await _savedAttachments.contains(_messageId);
      if (mounted && saved) setState(() => _savedOnDevice = true);
    } catch (_) {
      // Saving still works if local saved-state metadata is unavailable.
    }
  }

  String get _messageId => widget.envelope['id'].toString();

  @override
  void dispose() {
    _videoController?.dispose();
    super.dispose();
  }

  String _sizeLabel(int bytes) {
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(0)} KB';
    return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
  }

  Future<void> _saveFile() async {
    setState(() => _downloading = true);
    try {
      final bytes =
          await widget.api.downloadAttachment(widget.envelope['id'].toString());
      _documentBytes = bytes;
      final name = _details['filename']?.toString() ?? 'attachment';
      final savedPath = await FilePicker.saveFile(
        dialogTitle: 'Save to your phone',
        fileName: name,
        bytes: bytes,
      );
      if (mounted && savedPath != null) {
        setState(() => _savedOnDevice = true);
        try {
          await _savedAttachments.markSaved(_messageId);
        } catch (_) {
          // The document is already saved; keep the current chat state updated.
        }
        if (!mounted) return;
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('Saved $name to your phone')));
      }
    } catch (error) {
      if (mounted)
        ScaffoldMessenger.of(context)
            .showSnackBar(SnackBar(content: Text('Download failed: $error')));
    } finally {
      if (mounted) setState(() => _downloading = false);
    }
  }

  Future<void> _saveImage(Uint8List imageBytes) async {
    setState(() => _downloading = true);
    try {
      final filename = _details['filename']?.toString() ?? 'photo';
      final albumName = 'CryptoShield';
      final name = filename
          .replaceAll(RegExp(r'\.[^.]+$'), '')
          .replaceAll(RegExp(r'[^A-Za-z0-9_-]'), '_');
      await Gal.putImageBytes(imageBytes,
          name: name.isEmpty ? 'photo' : name, album: albumName);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
              content: Text('Image saved to Gallery · CryptoShield')),
        );
      }
    } catch (error) {
      if (mounted)
        ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(content: Text('Could not save image: $error')));
    } finally {
      if (mounted) setState(() => _downloading = false);
    }
  }

  void _openImage(Uint8List imageBytes) {
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (context) => Scaffold(
          backgroundColor: Colors.black,
          appBar: AppBar(
            backgroundColor: Colors.black,
            foregroundColor: Colors.white,
            title: Text(_details['filename']?.toString() ?? 'Photo'),
          ),
          body: Center(
            child: InteractiveViewer(
              minScale: 0.5,
              maxScale: 4,
              child: Image.memory(imageBytes, fit: BoxFit.contain),
            ),
          ),
        ),
      ),
    );
  }

  Future<void> _openPdf() async {
    try {
      setState(() => _downloading = true);
      final data = _documentBytes ??
          await widget.api.downloadAttachment(widget.envelope['id'].toString());
      if (!mounted) return;
      setState(() => _documentBytes = data);
      await Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (_) => Scaffold(
            appBar: AppBar(
              title: Text(_details['filename']?.toString() ?? 'Document'),
            ),
            body: PdfViewer.data(
              data,
              sourceName: _details['filename']?.toString() ?? 'document.pdf',
            ),
          ),
        ),
      );
    } catch (error) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Could not open PDF: $error')),
        );
      }
    } finally {
      if (mounted) setState(() => _downloading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final filename = _details['filename']?.toString() ?? 'Attachment';
    final bytes = (_details['size'] as num?)?.toInt() ?? 0;
    if (_contentType.startsWith('image/')) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          ClipRRect(
            borderRadius: BorderRadius.circular(12),
            child: FutureBuilder<Uint8List>(
              future: _imageBytes,
              builder: (context, snapshot) => snapshot.hasData
                  ? GestureDetector(
                      onTap: () => _openImage(snapshot.data!),
                      child: Image.memory(snapshot.data!,
                          width: 250, height: 210, fit: BoxFit.cover),
                    )
                  : SizedBox(
                      width: 250,
                      height: 150,
                      child: Center(
                        child: snapshot.hasError
                            ? IconButton(
                                tooltip: 'Retry loading image',
                                onPressed: () => setState(() => _imageBytes =
                                    widget.api.downloadAttachment(
                                        widget.envelope['id'].toString())),
                                icon: const Icon(Icons.broken_image_outlined),
                              )
                            : const CircularProgressIndicator(),
                      ),
                    ),
            ),
          ),
          Row(
            children: [
              Expanded(
                  child: Text('$filename · ${_sizeLabel(bytes)}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: Theme.of(context).textTheme.labelSmall)),
              IconButton(
                visualDensity: VisualDensity.compact,
                tooltip: 'Save image to Gallery',
                onPressed: _downloading || _imageBytes == null
                    ? null
                    : () async {
                        try {
                          await _saveImage(await _imageBytes!);
                        } catch (error) {
                          if (mounted)
                            ScaffoldMessenger.of(context).showSnackBar(SnackBar(
                                content: Text('Could not load image: $error')));
                        }
                      },
                icon: _downloading
                    ? const SizedBox.square(
                        dimension: 16,
                        child: CircularProgressIndicator(strokeWidth: 2))
                    : const Icon(Icons.download_rounded, size: 19),
              ),
            ],
          ),
        ],
      );
    }
    if (_contentType.startsWith('video/') && _videoController != null) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          FutureBuilder<void>(
            future: _videoReady,
            builder: (context, snapshot) {
              if (!snapshot.hasData &&
                  !(_videoController!.value.isInitialized)) {
                return SizedBox(
                    width: 230,
                    height: 150,
                    child: Center(
                        child: snapshot.hasError
                            ? const Icon(Icons.error_outline)
                            : const CircularProgressIndicator()));
              }
              return GestureDetector(
                onTap: () => setState(() => _videoController!.value.isPlaying
                    ? _videoController!.pause()
                    : _videoController!.play()),
                child: SizedBox(
                    width: 230,
                    child: AspectRatio(
                        aspectRatio: _videoController!.value.aspectRatio,
                        child: VideoPlayer(_videoController!))),
              );
            },
          ),
          Row(
            children: [
              Expanded(
                  child: Text('$filename · ${_sizeLabel(bytes)}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: Theme.of(context).textTheme.labelSmall)),
              IconButton(
                visualDensity: VisualDensity.compact,
                tooltip: 'Save video to Downloads',
                onPressed: _downloading ? null : _saveFile,
                icon: _downloading
                    ? const SizedBox.square(
                        dimension: 16,
                        child: CircularProgressIndicator(strokeWidth: 2))
                    : const Icon(Icons.download_rounded, size: 19),
              ),
            ],
          ),
        ],
      );
    }
    return SizedBox(
      width: 250,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: _isPdf && !_downloading ? _openPdf : null,
        child: Row(
          children: [
            Icon(
              _isPdf
                  ? Icons.picture_as_pdf_outlined
                  : Icons.insert_drive_file_outlined,
              color: colors.primary,
              size: 30,
            ),
            const SizedBox(width: 10),
            Expanded(
                child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                  Text(filename, maxLines: 2, overflow: TextOverflow.ellipsis),
                  Text(
                    _isPdf
                        ? (_savedOnDevice
                            ? 'PDF · Tap to open'
                            : '${_sizeLabel(bytes)} · PDF')
                        : _sizeLabel(bytes),
                    style: Theme.of(context).textTheme.labelSmall,
                  )
                ])),
            if (_savedOnDevice && _isPdf)
              const Icon(Icons.check_circle_outline_rounded, size: 20)
            else if (!_savedOnDevice)
              IconButton(
                  onPressed: _downloading ? null : _saveFile,
                  tooltip: 'Save to phone',
                  icon: _downloading
                      ? const SizedBox.square(
                          dimension: 18,
                          child: CircularProgressIndicator(strokeWidth: 2))
                      : const Icon(Icons.download_rounded)),
          ],
        ),
      ),
    );
  }
}

class _SecurityPage extends StatelessWidget {
  const _SecurityPage({required this.aesBits, required this.profile});
  final int aesBits;
  final Map<String, dynamic> profile;

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Text('How CryptoShield protects chats',
            style: Theme.of(context).textTheme.headlineMedium),
        const SizedBox(height: 8),
        Text(
            'Active profile: ${profile['label'] ?? 'Normal'} · ${_profileCipherLabel(profile, aesBits)}',
            style: Theme.of(context).textTheme.titleMedium),
        const SizedBox(height: 20),
        const _SecurityCard(
          icon: Icons.person_add_alt_1_rounded,
          title: '1. Contacts approve chats',
          subtitle:
              'A user sends a contact request. The other person must accept it. The backend rejects text and attachment sends until the contact is accepted.',
          status: 'Access control',
        ),
        const SizedBox(height: 10),
        const _SecurityCard(
          icon: Icons.vpn_key_outlined,
          title: '2. Accounts and RSA keys',
          subtitle:
              'The backend salts and hashes passwords with PBKDF2-HMAC-SHA256. It creates a 2048-bit RSA key pair for each account and stores the private key on the server.',
          status: 'Backend',
        ),
        const SizedBox(height: 10),
        const _SecurityCard(
          icon: Icons.tune_rounded,
          title: '3. Threat-based AES profile',
          subtitle:
              'Normal: AES-128-CBC. Mild signal: AES-192-CBC plus a separate derived AES-CMAC key. Severe signal: AES-256-GCM. The backend chooses the profile when each new message or file is sent.',
          status: 'Per message',
        ),
        const SizedBox(height: 10),
        const _SecurityCard(
          icon: Icons.draw_outlined,
          title: '4. RSA key wrapping and signature',
          subtitle:
              'A fresh AES key encrypts the content. The project RSA code wraps that AES key, and project RSA-PSS with SHA-256 signs the envelope so the server can detect changes.',
          status: 'RSA-PSS',
        ),
        const SizedBox(height: 10),
        const _SecurityCard(
          icon: Icons.storage_rounded,
          title: '5. Storage and delivery',
          subtitle:
              'SQLite stores the signed encrypted envelope and file metadata. On chat load, the server verifies the signature, unwraps the AES key, decrypts the content, and returns it to the app.',
          status: 'SQLite',
        ),
        const SizedBox(height: 18),
        const _InfoBanner(
          icon: Icons.visibility_outlined,
          title: 'This is server-side encryption, not end-to-end encryption',
          body:
              'The app sends readable message or file bytes to the backend; the backend can decrypt stored content because it holds the RSA private keys. The current phone setup uses HTTP on your local Wi-Fi, not TLS. Use demo data only.',
        ),
        const SizedBox(height: 12),
        const _InfoBanner(
          icon: Icons.science_outlined,
          title: 'Demo threat signals',
          body:
              'The Activity tab can simulate normal, mild, and severe signals. There is no real intrusion detection engine connected yet; an actual detector would need to report severity to this policy.',
        ),
      ],
    );
  }
}

class _SettingsPage extends StatelessWidget {
  const _SettingsPage({
    required this.username,
    required this.aesBits,
    required this.blockedUsers,
    required this.onUnblock,
    required this.onAesBitsChanged,
    required this.onLogout,
  });

  final String username;
  final int aesBits;
  final Set<String> blockedUsers;
  final Future<void> Function(String) onUnblock;
  final ValueChanged<int> onAesBitsChanged;
  final Future<void> Function() onLogout;

  @override
  Widget build(BuildContext context) {
    return ListView(
      padding: const EdgeInsets.all(20),
      children: [
        Text('Settings', style: Theme.of(context).textTheme.headlineMedium),
        const SizedBox(height: 8),
        Text('Signed in as @$username',
            style: Theme.of(context).textTheme.bodyLarge),
        const SizedBox(height: 22),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(18),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text('Encryption profile',
                    style: Theme.of(context).textTheme.titleMedium),
                const SizedBox(height: 6),
                const Text(
                    'Normal mode uses AES-128 + CBC by default. Mild and severe threat signals automatically switch to stronger profiles.'),
                const SizedBox(height: 12),
                DropdownButtonFormField<int>(
                  initialValue: aesBits,
                  decoration: const InputDecoration(
                      labelText: 'AES key size for new messages'),
                  items: const [128, 192, 256]
                      .map((bits) => DropdownMenuItem(
                          value: bits, child: Text('AES-$bits')))
                      .toList(),
                  onChanged: (value) {
                    if (value != null) onAesBitsChanged(value);
                  },
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        Card(
          child: ListTile(
            leading: const Icon(Icons.cloud_outlined),
            title: const Text('Backend connection'),
            subtitle: Text(defaultApiUrl),
          ),
        ),
        const SizedBox(height: 14),
        Text('Blocked accounts', style: Theme.of(context).textTheme.titleLarge),
        const SizedBox(height: 8),
        Card(
          child: blockedUsers.isEmpty
              ? const ListTile(title: Text('You have not blocked anyone.'))
              : Column(children: [
                  for (final account in blockedUsers)
                    ListTile(
                      leading: const Icon(Icons.block_rounded),
                      title: Text(account),
                      trailing: TextButton(
                        onPressed: () => onUnblock(account),
                        child: const Text('Unblock'),
                      ),
                    ),
                ]),
        ),
        const SizedBox(height: 18),
        OutlinedButton.icon(
          onPressed: onLogout,
          icon: const Icon(Icons.logout_rounded),
          label: const Text('Sign out'),
        ),
      ],
    );
  }
}

class _SecurityCard extends StatelessWidget {
  const _SecurityCard({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.status,
  });
  final IconData icon;
  final String title;
  final String subtitle;
  final String status;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Card(
      child: ListTile(
        contentPadding: const EdgeInsets.all(16),
        leading: Icon(icon, color: colors.primary, size: 28),
        title: Text(title),
        subtitle: Padding(
            padding: const EdgeInsets.only(top: 6), child: Text(subtitle)),
        trailing: Text(status, style: Theme.of(context).textTheme.labelMedium),
      ),
    );
  }
}

class _InfoBanner extends StatelessWidget {
  const _InfoBanner(
      {required this.icon, required this.title, required this.body});
  final IconData icon;
  final String title;
  final String body;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: colors.secondaryContainer.withValues(alpha: 0.55),
        borderRadius: BorderRadius.circular(18),
      ),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(icon, color: colors.onSecondaryContainer),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(title, style: Theme.of(context).textTheme.titleSmall),
                const SizedBox(height: 4),
                Text(body, style: Theme.of(context).textTheme.bodyMedium),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _EmptyPeopleCard extends StatelessWidget {
  const _EmptyPeopleCard();
  @override
  Widget build(BuildContext context) => const Card(
        child: Padding(
          padding: EdgeInsets.all(22),
          child: Column(
            children: [
              Icon(Icons.group_add_outlined, size: 34),
              SizedBox(height: 12),
              Text(
                  'No contacts yet. Add someone by username, then accept each other’s request to start a chat.'),
            ],
          ),
        ),
      );
}

class _EmptyChatNotice extends StatelessWidget {
  const _EmptyChatNotice();
  @override
  Widget build(BuildContext context) => const Padding(
        padding: EdgeInsets.all(32),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(Icons.mark_chat_unread_outlined, size: 42),
            SizedBox(height: 12),
            Text('No messages yet. Say hello!'),
          ],
        ),
      );
}

class _RetryCard extends StatelessWidget {
  const _RetryCard({required this.message, required this.onRetry});
  final String message;
  final Future<void> Function() onRetry;
  @override
  Widget build(BuildContext context) => Card(
        child: Padding(
          padding: const EdgeInsets.all(18),
          child: Column(
            children: [
              Text(message),
              const SizedBox(height: 12),
              OutlinedButton.icon(
                  onPressed: onRetry,
                  icon: const Icon(Icons.refresh),
                  label: const Text('Try again')),
            ],
          ),
        ),
      );
}
