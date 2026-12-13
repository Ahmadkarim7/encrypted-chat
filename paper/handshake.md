The purpose of the handshake is to create an authenticated and shared session between two users, before they exchange the encrypted chat messages. Ed25519 is used for identity authentication and digital signatures, X25519 is used for ephemeral Diffie-Hellman key exchange, HKDF-SHA256  is used for deriving session keys, and HMAC-SHA256 is used for key confirmation. The implementation uses four stages: HELLO, REPLY, FINISH, and ACK. HELLO is initiator-to-responder, where the initiator sends to the responder identity information, ephemeral X25519 public key, session identifier and signature. REPLY is responder-to-initiator, where the responder sends its corresponding identity and ephemeral-key information together with a signature binding the response to the original HELLO. FINISH is initiator-to-responder again, where message authentication code is used by the initiator to confirm that it derived the expected session keys. Finally, ACK is responder-to-initator, where the responder confirms its key derivation so the handshake can establish the session on both sides. 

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











