from Cryptodome.Cipher import AES, PKCS1_OAEP
from Cryptodome.PublicKey import RSA
from Cryptodome.Random import get_random_bytes
from io import BytesIO
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from pathlib import Path
import base64
import os
import zlib
import sys
import time
import logging

LOG_FILE = "./system.log"

logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO, #  (INFO, WARNING, ERROR, CRITICAL)
    format='%(asctime)s - %(levelname)s - %(message)s', # Date - Level - Message
    datefmt='%Y-%m-%d %H:%M:%S'
)

CRYPT_EXTENSION = ".ederLockAlgorithm"
SESSION_KEY_BYTES = 32 # AES-256
directory_to_watch = "./files_to_encrypt"
keys_directory = "./rsa_keys/"

'''
Generate two rsa keys that can be used later to encrypt and decrypt
specific files or inputs. Existing keys are never replaced, because the
files encrypted with them could not be recovered
'''
def generate_RSA_key(path):
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    private_path = path / "key.pri"
    public_path = path / "key.pub"
    if private_path.exists() or public_path.exists():
        raise FileExistsError(f"There are already RSA keys in {path}")

    new_key = RSA.generate(2048)
    # Only the owner can read the private key
    private_fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with open(private_fd, "wb") as f:
        f.write(new_key.export_key())

    with open(public_path, "xb") as f:
        f.write(new_key.public_key().export_key())

'''
Return a cipher object PKCS1OAEP_Cipher
that can be used to perform PKCS#1 OAEP encryption or decryption.
'''
def get_rsa_cipher(key_type):
    key_path = Path(keys_directory) / f"key.{key_type}"
    with open(key_path, "rb") as f:
        key = f.read()
    rsa_key = RSA.import_key(key)
    return (PKCS1_OAEP.new(rsa_key), rsa_key.size_in_bytes())

def encrypt(file_path):
    with open(file_path, "rb") as f:
        plaintext_from_file = f.read()
    compressed_text = zlib.compress(plaintext_from_file)
    session_key = get_random_bytes(SESSION_KEY_BYTES) #used only for this file
    cipher_aes = AES.new(session_key, AES.MODE_EAX)
    ciphertext, tag = cipher_aes.encrypt_and_digest(compressed_text)
    cipher_rsa, _ = get_rsa_cipher("pub")
    encrypted_session_key = cipher_rsa.encrypt(session_key)
    msg_payload = encrypted_session_key + cipher_aes.nonce + tag + ciphertext
    encrypted_text = base64.encodebytes(msg_payload) #alphanumeric text
    return encrypted_text

def decrypt(file_path):
    with open(file_path, "rb") as f:
        encrypted_text = f.read()
    encrypted_bytes = BytesIO(base64.decodebytes(encrypted_text))
    cipher_rsa, keysize_in_bytes = get_rsa_cipher("pri")
    # The nonce and the tag are 16 bytes each. The session key length comes from
    # the RSA block, so files made with the old 16-byte keys can still be read
    encrypted_session_key = encrypted_bytes.read(keysize_in_bytes)
    nonce = encrypted_bytes.read(16)
    tag = encrypted_bytes.read(16)
    ciphertext = encrypted_bytes.read()
    session_key = cipher_rsa.decrypt(encrypted_session_key)
    cipher_aes = AES.new(session_key, AES.MODE_EAX, nonce)
    decrypted = cipher_aes.decrypt_and_verify(ciphertext, tag)
    return zlib.decompress(decrypted)

def report(message, level=logging.INFO):
    logging.log(level, message)
    print(message)

'''
Add the extension to the full name (photo.jpg -> photo.jpg.ederLockAlgorithm),
so photo.jpg and photo.txt do not end up in the same file
'''
def get_encrypted_path(path):
    return path.with_name(path.name + CRYPT_EXTENSION)

def get_decrypted_path(path):
    return path.with_name(path.name.removesuffix(CRYPT_EXTENSION))

'''
The keys and the log can be inside the watched directory. Encrypting the
private key would make every file unrecoverable. Links are skipped because
the real file would stay readable somewhere else
'''
def is_protected(path):
    resolved = path.resolve()
    return (
        path.is_symlink()
        or resolved.is_relative_to(Path(keys_directory).resolve())
        or resolved == Path(LOG_FILE).resolve()
    )

'''
Write the result and only then delete the original. Mode "x" fails if the
destination exists, so no file is ever overwritten
'''
def replace_file(original, destination, transform):
    before = original.stat()
    content = transform(original)
    with open(destination, "xb") as f:
        try:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
            after = original.stat()
            if (before.st_mtime_ns, before.st_size) != (after.st_mtime_ns, after.st_size):
                raise OSError("the file changed while it was being processed")
        except BaseException:
            destination.unlink()
            raise
    original.unlink()

'''
Process one file and return if it was replaced. An error in one file is
reported, but it does not stop the daemon and the original file is kept
'''
def process_file(path, destination, transform, action):
    try:
        replace_file(path, destination, transform)
    except FileExistsError:
        report(f"[!] {path} was not {action}: {destination.name} already exists", logging.ERROR)
        return False
    except Exception as error:
        report(f"[!] {path} was not {action}: {error}", logging.ERROR)
        return False
    report(f"[*] File {action}: {path}")
    return True

def encrypt_file(path):
    #Prevent to encrypt a file already encrypted
    if path.name.endswith(CRYPT_EXTENSION) or is_protected(path):
        report(f"[*] Omitting {path}", logging.WARNING)
        return False
    return process_file(path, get_encrypted_path(path), encrypt, "encrypted")

def decrypt_file(path):
    if not path.name.endswith(CRYPT_EXTENSION) or is_protected(path):
        report(f"[*] Omitting {path}", logging.WARNING)
        return False
    return process_file(path, get_decrypted_path(path), decrypt, "decrypted")

class FileHandler(FileSystemEventHandler):
    def __init__(self, process):
        self.process = process

    def on_closed(self, event):
        self.process_event_path(event.src_path)

    #A file renamed inside the directory
    def on_moved(self, event):
        self.process_event_path(event.dest_path)

    def process_event_path(self, event_path):
        path = Path(event_path)
        #The file can be gone already, for example a temporary one
        if path.is_file():
            self.process(path)

def process_path(directory, process):
    path = Path(directory)
    if path.is_file():
        print(f"Processing a file: {path}. The script will not watch the directory")
        process(path)
        return
    if not path.is_dir():
        print(f"{path} does not exist")
        return

    #Watch first, so a file added during the first pass is not missed
    observer = Observer()
    observer.schedule(FileHandler(process), str(path), recursive=True)
    observer.start()
    try:
        print(f"\n[*] Processing all existing files in {directory}")
        #A list, since the directory changes while the files are processed
        for file in list(path.rglob("*")):
            if file.is_file():
                process(file)
        print("\n[*] Watching this directory... Press Ctrl+C to stop.")
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        observer.stop()
        observer.join()

def main():
    global directory_to_watch
    global keys_directory

    print(r"""
                        Welcome to Eder's crypt and decrypt script
                                                                   _...--.
                                                   _____......----'     .'
                                             _..-''                   .'
                                           .'                       ./
                                   _.--._.'                       .' |
                                .-'                           .-.'  /
                              .'   _.-.                     .  \   '
                            .'  .'   .'    _    .-.        / `./  :
                          .'  .'   .'  .--' `.  |  \  |`. |     .'
                       _.'  .'   .' `.'       `-'   \ / |.'   .'
                    _.'  .-'   .'     `-.            `      .'
                  .'   .'    .'          `-.._ _ _ _ .-.    :
                 /    /o _.-'               .--'   .'   \   |
               .'-.__..-'                  /..    .`    / .'
             .'   . '                       /.'/.'     /  |
            `---'                                   _.'   '
                                                  /.'    .'
                                                   /.'/.'
                                """)
    while True:
        number_option = input('''
                              
Welcome to this crypt-decrypt script. Chose one of the following 
options, by giving the option number. 
                          
1. Crypt a file or files

2. Decrypt a file or files
                              
3. Generate RSA keys
                              
4. Exit                       
                        
''')
        try:
            number_option = int(number_option)
        except ValueError:
            print("Please, input a number")
            continue
        
        match number_option:

            case 1:
                print(""" 
!!!
This script keeps watching the path given in case it is a dir, so if you don't
stop the script, it will continue crypting every file you put into the dir
!!!""")
                folder_to_crypt = input(f"""
Please, type an absolute path to the file or directory to keep watching and crypt,
or press enter to use the default directory ({directory_to_watch})\n""")
                if folder_to_crypt:
                    directory_to_watch = folder_to_crypt
                process_path(directory_to_watch, encrypt_file)
                continue

            case 2:
                print(""" 
!!!
This script keeps watching the path given in case it is a dir, so if you don't
stop the script, it will continue trying to decrypt every file you put into the dir
!!!""")
                directory_to_decrypt = input(f"""
Please, type an absolute path to the file or directory to keep watching and decrypt,
or press enter to use the default directory ({directory_to_watch})\n""")
                if directory_to_decrypt:
                    directory_to_watch = directory_to_decrypt
                process_path(directory_to_watch, decrypt_file)
                continue
            
            case 3:
                print("""
                      !!!
Keep a copy of the private key in a safe place. Without it, the encrypted
files cannot be recovered. Existing keys are never replaced
                      !!! 
""")
                desition = input("Press enter to continue, or type anything to go back\n")
                if desition:
                    continue
                while True:
                    keys_path = input(f"Type the dir path for the rsa keys, or press enter for default: {keys_directory}\n")
                    if keys_path:
                        try:
                            path = Path(keys_path)
                        except ValueError:
                            print("Type a valid dir path")
                            continue
                        if not path.is_dir():
                            print("Type a valid dir path")
                            continue
                        keys_directory = keys_path
                    break
                print("Generating RSA keys, please wait a moment...\n")
                try:
                    generate_RSA_key(keys_directory)
                except OSError as error:
                    report(f"[!] RSA keys were not generated: {error}", logging.ERROR)
                    continue
                logging.info("[*] RSA Keys generated")
                print("[*] RSA Keys generated")
            case 4:
                print("Thanks for using this script. Have a good day!")
                sys.exit()

            case _:
                print("Please, type a valid value")
                continue

if __name__ == "__main__":
    main()
