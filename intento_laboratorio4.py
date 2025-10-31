# cifrador_pycrypto.py

from Crypto.Cipher import AES, DES, DES3
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

def ajustar_clave(clave_bytes, tamano_esperado):
    """
    Ajusta la clave al tamaño requerido.
    - Si es más corta, la completa con bytes aleatorios.
    - Si es más larga, la trunca.
    """
    len_clave = len(clave_bytes)
    if len_clave < tamano_esperado:
        print(f"La clave es muy corta ({len_clave} bytes). Se completará hasta {tamano_esperado} bytes con datos aleatorios.")
        return clave_bytes + get_random_bytes(tamano_esperado - len_clave)
    elif len_clave > tamano_esperado:
        print(f"La clave es muy larga ({len_clave} bytes). Se truncará a {tamano_esperado} bytes.")
        return clave_bytes[:tamano_esperado]
    return clave_bytes

def cifrar_des(clave, iv, texto_plano):
    """Cifra un mensaje usando DES en modo CBC."""
    cipher = DES.new(clave, DES.MODE_CBC, iv)
    texto_plano_padded = pad(texto_plano, DES.block_size)
    texto_cifrado = cipher.encrypt(texto_plano_padded)
    return texto_cifrado

def descifrar_des(clave, iv, texto_cifrado):
    """Descifra un mensaje usando DES en modo CBC."""
    cipher = DES.new(clave, DES.MODE_CBC, iv)
    texto_plano_padded = cipher.decrypt(texto_cifrado)
    texto_plano = unpad(texto_plano_padded, DES.block_size)
    return texto_plano

def cifrar_3des(clave, iv, texto_plano):
    """Cifra un mensaje usando 3DES en modo CBC."""
    # pycrypto requiere que la clave 3DES sea de 16 o 24 bytes. Usaremos 24.
    cipher = DES3.new(clave, DES3.MODE_CBC, iv)
    texto_plano_padded = pad(texto_plano, DES3.block_size)
    texto_cifrado = cipher.encrypt(texto_plano_padded)
    return texto_cifrado

def descifrar_3des(clave, iv, texto_cifrado):
    """Descifra un mensaje usando 3DES en modo CBC."""
    cipher = DES3.new(clave, DES3.MODE_CBC, iv)
    texto_plano_padded = cipher.decrypt(texto_cifrado)
    texto_plano = unpad(texto_plano_padded, DES3.block_size)
    return texto_plano

def cifrar_aes(clave, iv, texto_plano):
    """Cifra un mensaje usando AES-256 en modo CBC."""
    cipher = AES.new(clave, AES.MODE_CBC, iv)
    texto_plano_padded = pad(texto_plano, AES.block_size)
    texto_cifrado = cipher.encrypt(texto_plano_padded)
    return texto_cifrado

def descifrar_aes(clave, iv, texto_cifrado):
    """Descifra un mensaje usando AES-256 en modo CBC."""
    cipher = AES.new(clave, AES.MODE_CBC, iv)
    texto_plano_padded = cipher.decrypt(texto_cifrado)
    texto_plano = unpad(texto_plano_padded, AES.block_size)
    return texto_plano

def manejar_algoritmo(nombre_algo, tamano_clave, tamano_iv, fn_cifrar, fn_descifrar, texto_plano_bytes):
    """
    Maneja el flujo de entrada, ajuste, cifrado y descifrado para un algoritmo.
    """
    print("\n" + "="*50)
    print(f"Procesando algoritmo: {nombre_algo}")
    print("="*50)

    # Solicitar clave y IV
    clave_str = input(f"Introduce la clave para {nombre_algo}: ")
    iv_str = input(f"Introduce el Vector de Inicialización (IV) para {nombre_algo}: ")

    # Convertir a bytes
    clave_bytes = clave_str.encode('utf-8')
    iv_bytes = iv_str.encode('utf-8')

    # Ajustar clave y IV
    clave_final = ajustar_clave(clave_bytes, tamano_clave)
    iv_final = ajustar_clave(iv_bytes, tamano_iv)

    print(f"\nClave final utilizada (en bytes): {clave_final}")
    print(f"IV final utilizado (en bytes):   {iv_final}")

    # Cifrado
    texto_cifrado = fn_cifrar(clave_final, iv_final, texto_plano_bytes)
    print(f"\nTexto Cifrado (en bytes): {texto_cifrado}")
    print(f"Texto Cifrado (en hexadecimal): {texto_cifrado.hex()}")

    # Descifrado
    texto_descifrado = fn_descifrar(clave_final, iv_final, texto_cifrado)
    print(f"\nTexto Descifrado: {texto_descifrado.decode('utf-8')}")
    print("="*50 + "\n")


def main():
    """Función principal del programa."""
    texto_plano_str = input("Introduce el texto a cifrar: ")
    texto_plano_bytes = texto_plano_str.encode('utf-8')

    # --- DES ---
    # Tamaño de clave: 8 bytes (64 bits)
    # Tamaño de IV: 8 bytes (64 bits)
    manejar_algoritmo("DES", 8, 8, cifrar_des, descifrar_des, texto_plano_bytes)

    # --- 3DES ---
    # Tamaño de clave: 24 bytes (192 bits) para la opción EDE3
    # Tamaño de IV: 8 bytes (64 bits)
    manejar_algoritmo("3DES", 24, 8, cifrar_3des, descifrar_3des, texto_plano_bytes)

    # --- AES-256 ---
    # Tamaño de clave: 32 bytes (256 bits)
    # Tamaño de IV: 16 bytes (128 bits)
    manejar_algoritmo("AES-256", 32, 16, cifrar_aes, descifrar_aes, texto_plano_bytes)


if __name__ == "__main__":
    main()
