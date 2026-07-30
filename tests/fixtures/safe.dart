// Safe Dart/Flutter fixture — the correct counterpart to `vulnerable.dart`.
// foxguard must report zero findings here.
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';

/// Read from the environment rather than hardcoding.
final apiKey = Platform.environment['API_KEY'] ?? '';

/// Fixed executable; nothing dynamic reaches the command.
const listCommand = 'ls';

Future<void> handleRequest(String userInput, db, HttpClient client) async {
  // Parameterised query — the `?` placeholder keeps input out of the SQL text.
  await db.rawQuery('SELECT * FROM users WHERE name = ?', [userInput]);

  // Literal command with a literal argument list.
  await Process.run(listCommand, ['-la']);

  // Path confined to a fixed location.
  final report = File('/var/data/report.json');
  await report.readAsString();

  // Certificate validation left intact; the callback makes a real decision.
  client.badCertificateCallback =
      (cert, host, port) => host == 'pinned.example.com';

  // SHA-256 rather than MD5/SHA-1.
  final digest = sha256.convert(userInput.codeUnits);

  // TLS endpoint.
  final endpoint = Uri.parse('https://api.example.com/v1/users');

  // Cryptographically secure RNG for a security-sensitive value.
  final sessionToken = Random.secure().nextInt(999999);

  print('$digest $endpoint $sessionToken $apiKey');
}
