# SNS Assignment 2 – Secure Communication System

This project implements a secure communication system between a doctor server and patient clients. It uses network programming with sockets, multithreading, and cryptographic techniques including ElGamal digital signatures and AES encryption to ensure secure authentication and communication. The implementation follows the requirements outlined in the assignment.

| Team Member    | Roll Numver |
|----------------|-------------|
| Adarsh Sharma  | 2024201066  |
| Viral Shah     | 2024201014  |
| Bhautik Ramani | 2024201077  |

## Features

- **Secure Handshake and Authentication:**  
  Uses the ElGamal signature scheme for message authentication between doctor and patient.
  
- **Session Key Exchange:**  
  Patient and doctor negotiate session keys using ElGamal encryption, then derive a hashed session key.
  
- **Group Key Management:**  
  The doctor constructs a group session key for encrypted broadcast messages to all connected patients.
  
- **Message Encryption:**  
  AES encryption (CBC mode) is used to encrypt/decrypt messages exchanged between doctor and patient.
  
- **Robust Networking:**  
  Both patient (client) and doctor (server) use socket programming and multithreading to support multiple concurrent sessions and real-time message exchange.
  
- **Timeout and Block Management:**  
  Sessions use time-based validations, and patients may be blocked if protocol requirements are not met.

## File Structure

- **doc.py**  
  Implements the doctor server which:
  - Listens for incoming patient connections.
  - Handles authentication and session key exchange.
  - Broadcasts encrypted messages using the group session key.
  - Monitors session validity and manages blocked connections.
  
- **pat.py**  
  Implements the patient client which:
  - Connects to the doctor's server.
  - Performs the handshake, authentication, and session key exchange.
  - Receives broadcast from doctor and supports sending replies.
  
- **display.py**  
  Contains the `Display` class used for colored output and printing status messages.
  
- **elGamal.py**  
  Contains:
  - `ElGamalAlgo` class for key generation, encryption/decryption, signing, signature verification, and hashing.
  - `AESEnc` class for AES encryption/decryption.
  - `MinHeapMap` class to help manage session time tracking.
  
- **doctor_info.txt**  
  Configuration file specifying the IP and port details for the doctor’s server.



## Setup and Running

1. **Doctor Server:**  
   Open a terminal in the project folder and run:
   ```bash
   python doc.py doctor_info.txt
   ```
   The server will start listening on the IP and port specified in `doctor_info.txt`.

2. **Patient Client:**  
   Open another terminal and run:
   ```bash
   python pat.py <patient_ip:patient_port> doctor_info.txt
   ```
   Replace `<patient_ip:patient_port>` with your local IP and desired port (e.g., `127.0.0.1:6001`).

3. **Communication:**  
   - The doctor can send messages to all connected patients via the terminal.
   - Patients can send encrypted replies; use the words "exit" or "quit" to disconnect gracefully.
   - Time-based validations ensure that stale or delayed messages are rejected.

## Assumptions:
1) Performance Analysis is by-default Disabled.
2) Group keys are calculated based on current number of patients & if some new patient joins, Group key is recalculated according to the new patient & it is reshared to all patients again.
3) Blocking delay is increased if patient sends request in its blocking period.
4) Sometimes group key Opcode:30 is printed multiple times as multiple patients are updating group key (Multi threading)
5) Session timer is kept of 500 seconds between a doctor and patient.
6) Group key is encrypted through AES and sent as broadcast for establishing it.


## Code Overview
- **Key Establishment:**
When Doctor gets connected, It calculates its Public & Private Keys, Then when Patient sends Connection request to doctor, Doctor accepts the request & Sends its public key to patient, after receiving it, patient sends its public key to doctor.



- **Authentication:**  
  The patient sends an ElGamal-signed message containing a timestamp, random number, and other parameters. The doctor verifies the signature, decrypts the session key, re-encrypts it, and sends back a signed message. Both sides then compute a hash combining time and key values to finalize the session key.

- **Encryption:**  
  AES in CBC mode is utilized for symmetric encryption. The key is padded and trimmed to 32 characters for AES consistency.

- **Group Key Creation & Management:**
Doctor initially generates Group key according to all the active patients' session key & Sends that to all connected patients, then suppose if some new patient joins, then we are recalculating the group key according the new session key we've received.  


- **Session Management:**  
  The doctor server uses the `MinHeapMap` (a combination of a min-heap and a dictionary) to keep track of the last active session time for each patient connection and disconnects stale sessions.

- **Patient Blocking & UnBlocking:**
Whenever the session key verification is mismatched between Doctor & patient, Doctor Blocks the patient for 50 seconds (Instead of 24 hours) & Notifies the same to the Patient, and IF PATIENT SENDS REQUEST TO DOCTOR IN THAT BLOCKING PERIOD, THEN THE BLOCKING DELAY IS INCREASED MORE AS THE PENALTY TO THE PATIENT.

## Opcode Table

The following opcodes are used throughout the system as defined in the assignment:

| Code                  | Message / Identifier                     | Description                                                    |
|-----------------------|------------------------------------------|----------------------------------------------------------------|
| 
| OPCODE: 10            | KEY_VERIFICATION                         | Key verification message.                                      |
| OPCODE: 20            | SESSION_TOKEN_SUCCESS_MESSAGE            | Session token validation success indicator.                    |
| OPCODE: 30            | GROUP_KEY                                | Group key message used during group key distribution.          |
| OPCODE: 40            | ENC_MSG                                  | Encrypted message indicator.                                   |
| OPCODE: 50            | DEC_MSG                                  | Decrypted message indicator.                                   |
| OPCODE: 60            | DISCONNECT_SUCCESS_MESSAGE               | Disconnect success confirmation message.                       |

