# CipherHook: OS-Level File Encryption
  
**Developer:** Eder Gutiérrez  
**Date:** February 24, 2026


## 1. Introduction

This project implements a comprehensive cybersecurity system focused on cryptography using **Python**. Unlike a standard linear script, this program is designed as an event-driven **daemon** (background process) capable of proactively monitoring the file system, including recursive subdirectories.

The primary objective is to solve the speed limitations of the RSA algorithm and the key exchange vulnerability of AES by combining both into a robust, fast, and automated system. It ensures data integrity without constant user intervention, provides real-time terminal feedback, and maintains an audit log.





## 2. Development: Tools and Logic

### A. Tech Stack

| Tool | Role in Project |
| :--- | :--- |
| **Python 3.x** | Core development language. |
| **PyCryptodome** | Implementation of RSA (Asymmetric) and AES-256 (Symmetric) algorithms. |
| **Watchdog** | Kernel event management for real-time directory monitoring. |
| **Pathlib** | Advanced manipulation of file paths and extensions. |
| **Zlib** | Data compression prior to encryption to optimize storage. |
| **Logging** | Native library used for technical audit logs. |

### B. Hybrid Cryptography Logic
The system operates under the following mathematical workflow to ensure both security and efficiency:

1. **Symmetric Encryption:** A random 32-byte *Session Key* is generated to encrypt the file using **AES-256** in EAX mode.
   $$C = E_{AES\_K}(P)$$
2. **Asymmetric Encryption:** The *Session Key* is encrypted using the **RSA-2048** Public Key.
   $$K_{enc} = E_{RSA\_Pub}(K)$$
3. **Packaging:** A payload is constructed by concatenating the encrypted key, the *nonce*, the authenticity *tag*, and the encrypted content, all encoded in **Base64** for portability.

### C. Event-Driven Architecture

* **Observer Pattern:** Implemented via the `watchdog` library, subscribing to file system events where `on_closed` acts as the primary trigger. Files renamed inside the directory are handled too.
* **Security Filters:** A custom suffix system (`.ederLockAlgorithm`) prevents infinite encryption loops. It is added to the full name (`photo.jpg.ederLockAlgorithm`), so the original extension is restored on decryption. The key folder, the log and symbolic links are never encrypted.
* **Lifecycle Management:** The original is deleted with `path.unlink()` only after the result is on disk. Existing files are never overwritten, and a file that fails is kept and reported without stopping the daemon.
* **User-Friendly Interface:** Real-time visual guidance in the terminal to monitor ongoing processes.


## 3. Conclusion
This implementation demonstrates that information security depends not only on algorithmic robustness but also on the supporting architecture. By integrating event-based monitoring, the system evolves from a manual tool into an automated, transparent security service. With **RSA-2048** and **AES-256-EAX**, the encrypted files cannot be read without the private key.


## 4. Installation and Usage Guide

### A. Prerequisites
* **Python 3.10** or higher.
* **Pip** (Python package manager).

### B. Environment Setup
It is highly recommended to use a virtual environment (`venv`) to avoid dependency conflicts.

1. **Create the virtual environment:**
   ```bash
   python3 -m venv venv
   ```
2. **Activate the environment:**
    ```bash
    source venv/bin/activate
    ```

3. **Install dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

### C. Running the System

Launch the main script with the following command:
```bash
python main.py
```

*Follow the on-screen instructions to generate RSA keys or start directory monitoring for encryption/decryption.*

### D. Running the Tests

```bash
python -m unittest tests
```

## 5. Known Limitations

* This is a learning project, not a replacement for audited encryption software.
* Deleting a file does not wipe its blocks, so the plaintext could be recovered from the disk.
* The private key is stored without a passphrase, readable only by its owner. Back it up: without it the files are lost.
* A file moved in from outside the watched directory may not trigger the event. It is encrypted the next time the script starts.
* Each file is read into memory, so very large files are not suitable.
