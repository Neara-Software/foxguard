// Intentionally vulnerable Dart/Flutter fixture for foxguard's rule tests.
// Every construct below is flagged by a `dart/*` rule.
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';

const apiKey = "EXAMPLE-FAKE-CREDENTIAL-DO-NOT-USE-0000";

Future<void> handleRequest(String userInput, db, HttpClient client) async {
  // dart/taint-sql-injection: interpolated SQL reaches a raw query sink.
  final query = "SELECT * FROM users WHERE name = '$userInput'";
  await db.rawQuery(query);

  // dart/no-sql-injection: SQL assembled inline by concatenation.
  await db.rawUpdate("UPDATE users SET name = '" + userInput + "' WHERE id = 1");

  // dart/no-command-injection
  await Process.run(userInput, []);

  // dart/no-path-traversal + dart/taint-path-traversal
  final report = File('/var/data/' + userInput);
  await report.readAsString();

  // dart/no-tls-disabled
  client.badCertificateCallback = (cert, host, port) => true;

  // dart/no-weak-crypto
  final digest = md5.convert(userInput.codeUnits);

  // dart/no-insecure-transport
  final endpoint = Uri.parse('http://api.example.com/v1/users');

  // dart/no-insecure-random
  final sessionToken = Random().nextInt(999999);

  print('$digest $endpoint $sessionToken $apiKey');
}
