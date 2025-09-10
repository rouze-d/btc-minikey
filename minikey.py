import random
import hashlib
import secp256k1 as ice
import time
import multiprocessing

filename = 'casascius.txt'  # File with known Casascius addresses
#ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

# Read addresses from the file
def read_addresses():
    with open(filename) as file:
        return set(file.read().split())

add = read_addresses()

# Optimized SHA256 hashing function
def sha256(x):
    return hashlib.sha256(x.encode('utf-8')).digest()

def gen():
    """Generate a random mini-key (22 characters)."""
    return 'S' + ''.join(random.choices(ALPHABET, k=21))

def check_key(minikey, add):
    """Check if a generated mini-key produces an address in the provided set."""
    pvk = sha256(minikey)
    addr_compress = ice.privatekey_to_address(0, True, int.from_bytes(pvk, "big"))
    addr_uncompress = ice.privatekey_to_address(0, False, int.from_bytes(pvk, "big"))

    
    if addr_compress in add or addr_uncompress in add:
        return f"FOUND!!!\nPrivateKey= {pvk.hex()}\nAddress Compress = {addr_compress}\nAddress Uncompress = {addr_uncompress}\nMinikey = {minikey}"
    return None

def worker(counter, add, found):
    """Worker function for multiprocessing."""
    st = time.time()
    screen_print_after_keys = 10  # Show progress every 10 keys
    
    while True:
        mini_key = gen()
        result = check_key(mini_key, add)


        if result:
            found.value += 1
            with open('winner.txt', 'a') as f:
                f.write(f'\n{result}\n')
        
        counter.value += 1  # Increment the shared counter

        if counter.value % screen_print_after_keys == 0:
            pvk = sha256(mini_key)
            addr_compress = ice.privatekey_to_address(0, True, int.from_bytes(pvk, "big"))
            addr_uncompress = ice.privatekey_to_address(0, False, int.from_bytes(pvk, "big"))
            keys_per_second = round(counter.value / (time.time() - st))
            print(f'Checked: {counter.value:,} - Found: {found.value} - Keys/s: {keys_per_second:,} - Minikey: {mini_key} {addr_compress} {addr_uncompress}')

def main():
    st = time.time()
    num_processes = multiprocessing.cpu_count()  # Use all available CPU cores
    
    # Shared counter for tracking progress
    counter = multiprocessing.Value('i', 0)
    # Shared found counter to track how many addresses are found
    found = multiprocessing.Value('i', 0)
    
    # Create and start the worker processes manually
    processes = []
    for _ in range(num_processes):
        p = multiprocessing.Process(target=worker, args=(counter, add, found))
        processes.append(p)
        p.start()

    # Wait for all processes to finish
    for p in processes:
        p.join()

if __name__ == "__main__":
    main()
