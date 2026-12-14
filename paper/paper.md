# Identity - Christian 

The first phase of our encrypted chat application focuses on establishing a permanent cryptographic identity for each user. For this implementation, we used Ed25519, an elliptic curve digital signature algorithm that allows users to sign data with a private key and verify signatures using the corresponding public key.

When a user creates an identity, their private key is stored locally in the keys directory and reused when the application restarts. SHA-256 is used to generate safe filenames based on the usernames. Since usernames cannot prove someone’s identity, digital signatures allow users to verify with their signed private keys

Our application uses Trust on First Uses to establish trust between the users. During the first connection, a peer’s public key is stored in a local JSON file after their signature is verified. During future connections, the application compares the presented public key with previously stored key. If the key is a match, the identity is accepted. If the key changes, the application raises an error without replacing the original trusted key. This would allow for the application to detect unexpected identity changes without requiring a centralized certificate authority. Some limitations of Trust on First Uses is that it remains vulnerable to man-in-the-middle attacks during the first connection. Verifying a signature proves possession of a private key but does not prove the person’s real identity. We implemented SHA-256 fingerprints that users can manually compare through a separate trusted communication channel, this reduces the risk of man-in-the-middle attacks.

We conducted five unit tests using pytest to verify identity persistence, key-change detection, TOFU and consistent fingerprints. All five tests passed successfully. After everything is implemented, the identity and authentication module will allow users to maintain permanent cryptographic identities, verify digital signatures and detect unexpected public key changes. Overall, this phase establishes the foundation.

https://private-user-images.githubusercontent.com/257873119/740527577-0f9785eb-f8af-492e-8e76-127deca78ee9.png?jwt=eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJnaXRodWIuY29tIiwiYXVkIjoicmF3LmdpdGh1YnVzZXJjb250ZW50LmNvbSIsImtleSI6ImtleTUiLCJleHAiOjE3OTcyMDQxMjcsIm5iZiI6MTc5NzIwMzgyNywicGF0aCI6Ii8yNTc4NzMxMTkvNzQwNTI3NTc3LTBmOTc4NWViLWY4YWYtNDkyZS04ZTc2LTEyN2RlY2E3OGVlOS5wbmc_WC1BbXotQWxnb3JpdGhtPUFXUzQtSE1BQy1TSEEyNTYmWC1BbXotQ3JlZGVudGlhbD1BS0lBVkNPRFlMU0E1M1BRSzRaQSUyRjIwMjYxMjEzJTJGdXMtZWFzdC0xJTJGczMlMkZhd3M0X3JlcXVlc3QmWC1BbXotRGF0ZT0yMDI2MTIxM1QyMzE3MDdaJlgtQW16LUV4cGlyZXM9MzAwJlgtQW16LVNpZ25hdHVyZT04Y2FmNTg0OTI1MGIwYzJmZDNkZDI2MjI0NTI5MDJjNTE1YmZjYzRlMzJmZDNmZDU2MmViYjJmYjgzZGQ3NmNjJlgtQW16LVNpZ25lZEhlYWRlcnM9aG9zdCZyZXNwb25zZS1jb250ZW50LXR5cGU9aW1hZ2UlMkZwbmcifQ.IUDv0_Aq9rBDldq5H0g4uTeYRtiz9TMmA4y3wWxLBAE

# Handshake - Johanna 

The purpose of the handshake is to create an authenticated and shared session between two users, before they exchange the encrypted chat messages. Ed25519 is used for identity authentication and digital signatures, X25519 is used for ephemeral Diffie-Hellman key exchange, HKDF-SHA256  is used for deriving session keys, and HMAC-SHA256 is used for key confirmation. The implementation uses four stages: HELLO, REPLY, FINISH, and ACK. HELLO is initiator-to-responder, where the initiator sends to the responder identity information, ephemeral X25519 public key, session identifier and signature. REPLY is responder-to-initiator, where the responder sends its corresponding identity and ephemeral-key information together with a signature binding the response to the original HELLO. FINISH is initiator-to-responder again, where message authentication code is used by the initiator to confirm that it derived the expected session keys. Finally, ACK is responder-to-initator, where the responder confirms its key derivation so the handshake can establish the session on both sides. All 4 handshake messages are transmitted in plaintext. 

The process of key derivation happens after the public ephemeral X25519 keys are exchanged. Both participants independently calculate the same shared secret using their own ephemeral private key and the ephemeral public key of the other participant. After, the shared secret is passed into HKDF-SHA256; HKDF derives 4 separate 32-byte keys: 1 encryption key for each communication direction and 1 key-confirmation key for each participant. The key separation used here ensures that messages sent in opposite directions use different encryption keys, and that message encryption remains separate from key-confirmation operation. 

Forward secrecy is established because the implementation uses ephemeral keys rather than long-term identity keys. Identity keys authenticate the exchange, but the ephemeral keys generate the shared secret. This provides forward secrecy. 

Various handshake tests are performed using pytest. These include successful handshake, rejection of modified HELLO, REPLY, and FINISH signatures, rejection of a modified ephemeral public key, and rejection of incorrect FINISH and ACK confirmation values. The success of these tests shows that the handshake can establish matching session keys and detect message manipulation during the exchange. 

Handshake: Diagram of Process 

Alice                                    Bob 
—------------HELLO—--------------->  ID + ephemeral public key + session ID + Ed25519 signature 
←—---------REPLY—----------------- ID + ephemeral public key + Ed25519 signature 
—-----------FINISH—-----------------> HMAC key confirmation + Ed25519 signature
←—----------ACK—------------------- HMAC key confirmation 
             Secure session


<img width="1394" height="472" alt="image" src="https://github.com/user-attachments/assets/5deb3947-4acb-4f4b-825b-7eef1402b216" />

# Secure Messaging and Message Protection - Ahmad 

## 1. Authenticated Encryption (AEAD)

My part of the project was to implement secure messaging and connect all three parts of the application together. After two users establish a secure session through the authenticated key exchange, they can start sending encrypted messages.

For encryption, we used AES-256-GCM from the Python cryptography library. AES-GCM is an example of Authenticated Encryption with Associated Data (AEAD). We chose it because it provides confidentiality and integrity. Confidentiality means that an unauthorized person cannot read the message, while integrity means that unauthorized changes to the message can be detected.

Each user has two different session keys. One key is used for sending messages, and the other is used for receiving messages. When Alice sends a message, she encrypts it using her sending key, and Bob decrypts it using his corresponding receiving key.

We also use Associated Data (AAD) to protect information such as the sender, receiver, session ID and sequence number. This information is not encrypted, but it is authenticated. If an attacker changes this information, the message will fail verification.

## 2. Nonces and Replay Protection

AES-GCM requires a unique nonce for every message encrypted with the same key. Reusing a nonce with the same key can cause serious security problems.

To prevent this, we implemented sequence numbers. Each direction starts with a sequence number of zero. Every time a message is encrypted, the sequence number increases by one. We convert this number into a 12-byte nonce for AES-GCM.

Sequence numbers also help us prevent replay attacks. A replay attack happens when an attacker records a valid encrypted message and sends it again.

Our application keeps track of the highest successfully received sequence number. If a message arrives with a sequence number that has already been received or is older, the application rejects it. The receiving counter is only updated after the message passes authentication and payload validation.

This prevents the same message from being accepted multiple times. However, one limitation of our approach is that legitimate messages arriving out of order may also be rejected.

## 3. Client Integration

Another part of my task was connecting the identity, handshake and messaging modules inside the client application.

The identity module manages the users' long-term identities. The handshake module establishes shared session keys, and the messaging module uses those keys to encrypt and decrypt messages.

We added commands that allow users to establish a secure session, send encrypted messages and close a session. The client requires an established secure session before allowing users to send chat messages.

When a session is closed, its session state and keys are discarded from the application's active state. If the users want to communicate again, they must establish a new secure session with fresh keys. Python does not guarantee that discarded secrets are immediately erased from memory.

We kept the professor's original relay server unchanged because encryption and decryption happen on the clients rather than the server.

## 4. Threat Model

In our project, we assume that an attacker, Eve, may have control over the network or the relay server. Eve may be able to observe, record, modify, replay, reorder or block messages.

Our goal is to prevent Eve from reading private messages or modifying them without being detected.

We assume that the users' computers, cryptographic libraries and private keys are secure. We also assume that the users have established trust in each other's correct identity keys. If these assumptions are broken, some of our security guarantees may no longer apply.

## 5. Security Analysis and Limitations

Although our application provides several security features, it does not protect against every possible attack.

First, the relay server can still see metadata, such as who is communicating with whom, when messages are sent and the approximate size of the messages. Our application protects message contents but does not provide anonymity.

Second, an attacker controlling the relay can block or delay messages. Encryption cannot prevent this type of denial-of-service attack.

Third, if an attacker gains access to a user's computer or current session keys, they may be able to read messages from that session.

Our application provides forward secrecy at the session level because fresh temporary Diffie-Hellman keys are generated for each secure session. However, we did not implement a per-message ratchet. Therefore, compromising a session's encryption keys may expose messages protected by those keys.

Overall, our application provides confidentiality, message integrity, authentication within an established secure session, replay protection and session-level forward secrecy. However, its security also depends on proper identity verification and protecting the users' devices and private keys.

## 6. Testing and Demonstrations

We used unit tests and the professor's relay server code to test our application locally.

### 6.1 Unit Testing

We ran a total of 18 unit tests covering identity management, authenticated key exchange and secure messaging. All 18 tests passed.

My messaging tests checked encryption and decryption, communication in both directions, tampering detection, sequence numbers, replay protection and authenticated session-close messages.

### 6.2 Establishing a Secure Session

We started two clients, Alice and Bob, and established a secure session. Both users received the same session ID and successfully exchanged messages.

This demonstrated that the identity, handshake and messaging modules were working together.

![Alice establishing a secure session](../screenshots/01-secure-session-alice.png)

![Bob establishing a secure session](../screenshots/01-secure-session-bob.png)

### 6.3 Relay Visibility

We tested the application using relay-view mode on port 5001. Alice sent the message "This is a secret message" to Bob.

The relay received an encoded encrypted packet instead of the original readable message. Bob successfully decrypted the packet and displayed the original message.

This demonstrated that the message contents were protected from the relay. Base64 encoding is only used for transporting the packet; AES-GCM provides the encryption.

![Alice's relay-view output](../screenshots/02-relay-view-alice.png)

![Bob receiving the decrypted message](../screenshots/02-relay-view-bob.png)

### 6.4 Tampering Detection

We used the tampering relay on port 5002 to test what happens when transmitted packets are modified. Our unit test for ciphertext tampering passed.

The purpose of the relay test was to demonstrate that modified packets are rejected instead of being displayed as valid messages.

<!-- Before submission: check Bob's actual rejection screenshot and describe whether the modified packet failed decoding or AES-GCM authentication. -->

![Tampering test at Alice's client](../screenshots/03-tampering-alice.png)

![Tampering test at Bob's client](../screenshots/03-tampering-bob.png)

![Tampering relay server output](../screenshots/03-tampering-server.png)

### 6.5 Replay Protection

We used the replaying relay on port 5003 to simulate an attacker sending the same encrypted message twice.

Bob accepted the original message but rejected the duplicate because its sequence number had already been received.

This demonstrated that our application can detect replayed chat messages.

![Alice sending messages during the replay test](../screenshots/04-replay-alice.png)

![Bob rejecting a replayed message](../screenshots/04-replay-bob.png)

![Replaying relay server output](../screenshots/04-replay-server.png)

### 6.6 Identity Key Change

We tested identity key changes by backing up a test user's original identity key and generating a new one while preserving the other user's trusted-key records.

The purpose of this test was to check whether an unexpected identity change is rejected rather than automatically trusted.

<!-- Before submission: verify the actual rejection message in Alice's screenshot and explain the observed result. -->

![Identity key change test at Alice's client](../screenshots/05-key-change-alice.png)

![Identity key change test at Bob's client](../screenshots/05-key-change-bob.png)

### 6.7 Session Termination and Re-establishment

We tested closing a secure session and establishing another session using fresh keys.

This demonstration is intended to show that users can end a secure conversation and establish a new one instead of continuing to reuse the previous session.

<!-- Before submission: verify that both session IDs differ and both messages were delivered, then describe the observed result. -->

![Alice's session close and restart test](../screenshots/06-new-session-alice.png)

![Bob's session close and restart test](../screenshots/06-new-session-bob.png)

# Security Analysis & Tradeoffs 

Eve could defeat our system through a man-in-the-middle attack during the first connection. This is because the protocol uses Trust On First Use (TOFU). More specifically, if Alice and Bob have never communicated before (and neither has the other's public key stored), then Eve could intercept their initial HELLO and REPLY messages. Eve could substitute her own public keys while impersonating Alice to Bob and Bob to Alice, and neither user would have a previous key to make a comparison. So Eve could establish separate encrypted sessions with Alice and Bob, and potentially read and forward their messages. 

Generally, Eve can control the relay server; she can observe, intercept, and otherwise modify network traffic; and she can record encrypted traffic for future analysis. 

Forward secrecy is at a session-level through ephemeral X25519 keys. Attackers should not be able to access past messages through compromise of a long-term identity key, but compromise of an active session key could expose that session as well as future messages to decryption. 

Other attacks that our system cannot handle include theft of private identity keys, malicious recipients saving or sharing decrypted messages, or denial-of-service attacks. 

# References

- NIST Special Publication 800-38D, Galois/Counter Mode (GCM): https://csrc.nist.gov/pubs/sp/800/38/d/final
- RFC 8032, Edwards-Curve Digital Signature Algorithm (EdDSA): https://www.rfc-editor.org/rfc/rfc8032
- RFC 7748, Elliptic Curves for Security (X25519): https://www.rfc-editor.org/rfc/rfc7748
- RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF): https://www.rfc-editor.org/rfc/rfc5869
- RFC 2104, HMAC: Keyed-Hashing for Message Authentication: https://www.rfc-editor.org/rfc/rfc2104
- RFC 4251, The Secure Shell (SSH) Protocol Architecture (Trust On First Use): https://www.rfc-editor.org/rfc/rfc4251
- Python Cryptography Library, Ed25519: https://cryptography.io/en/latest/hazmat/primitives/asymmetric/ed25519/
- Python Cryptography Library, X25519: https://cryptography.io/en/latest/hazmat/primitives/asymmetric/x25519/
- Python Cryptography Library, Key Derivation Functions (HKDF): https://cryptography.io/en/latest/hazmat/primitives/key-derivation-functions/
-  Python Cryptography Library, Authenticated Encryption: https://cryptography.io/en/latest/hazmat/primitives/aead/

# Contributions 

Protocol Design - Ahmad 
Code - Christian (Identity), Johanna (Handshake), Ahmad (Messages) 
Paper - Christian (Identity), Johanna (Handshake, Security), Ahmad (Messages) 
ReadMe - 
