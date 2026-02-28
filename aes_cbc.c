#include <string.h>
#include <sys/random.h>

#include <openssl/aes.h>
#include "../Challenge9/padding.c"

int getCiphertextLengthAES128(int plaintextLength){
    int paddingLength = 16 - (plaintextLength % 16);
    int paddedPlaintextLength = plaintextLength+paddingLength;
    return paddedPlaintextLength;
}

/*  c1 = AESe(xor(p1, IV), key)
*   c2 = AESe(xor(p2, c1), key)
*   c3 = AESe(xor(p3, c2), key)
*   ...
*   cn = AESe(xor(pn,cn-1). key)
*/
unsigned char* aes_cbc_encrypt(unsigned char* plaintext, int plaintextLength, unsigned char* initializationVector,unsigned char* key, int keylength){
    int paddingLength = keylength - (plaintextLength % keylength);
    int paddedPlaintextLength = plaintextLength+paddingLength;

    unsigned char* paddedPlaintext = applyPadding(plaintext,keylength);
    unsigned char* result = calloc(paddedPlaintextLength,sizeof(unsigned char));

    unsigned char* previousCiphertext = initializationVector;

    unsigned char* currentPlaintext = calloc(keylength,sizeof(unsigned char));
    unsigned char* xorString = calloc(keylength,sizeof(unsigned char));
    unsigned char* ciphertext = calloc(keylength,sizeof(unsigned char));


    AES_KEY aesKey;
    AES_set_encrypt_key(key, 128, &aesKey);

    // currentPlaintext = paddedPlaintext[0:keysize]
    memcpy(currentPlaintext,paddedPlaintext,keylength);

    for(int i=0;i<paddedPlaintextLength;i+=keylength){
        
        // temp = xor(pn, cn-1)
        for(int j=0;j<keylength;j++){
            xorString[j] = currentPlaintext[j] ^ previousCiphertext[j];
        }
        
        // cn = AESe(temp, key)
        AES_encrypt(xorString, ciphertext, &aesKey);

        // pn = pn+1
        memcpy(currentPlaintext,paddedPlaintext,keylength);
        // cn-1 = cn
        previousCiphertext = ciphertext;
        memcpy(result+i, ciphertext, keylength);
    }
    free(paddedPlaintext);
    free(currentPlaintext);
    free(xorString);
    free(ciphertext);
    return result;
}


/*
*   p1 = xor(IV, AESd(c1, key))
*   p2 = xor(c1, AESd(c2, key))
*   p3 = xor(c2, AESd(c3, key))
*   ...
*   pn = xor(cn-1,AESd(cn))
*/

unsigned char* aes_cbc_decrypt(unsigned char* ciphertext, 
                              int ciphertextLength, 
                              unsigned char* initializationVector,
                              unsigned char* key, 
                              int blockLength)
{
    unsigned char* result = calloc(ciphertextLength,sizeof(unsigned char));
    unsigned char* temp = calloc(blockLength,sizeof(unsigned char));
    unsigned char* currentCiphertext = calloc(blockLength, sizeof(unsigned char));
    unsigned char* previousCiphertext= calloc(blockLength, sizeof(unsigned char));

    AES_KEY aesKey;
    AES_set_decrypt_key(key, 128, &aesKey);

    memcpy(previousCiphertext,initializationVector,blockLength);

    for(int i=0;i<ciphertextLength;i+=blockLength){

        memcpy(currentCiphertext, ciphertext+i,blockLength);

        AES_decrypt(currentCiphertext, temp, &aesKey);
        for(int j=0;j<blockLength;j++){
            result[i+j] = previousCiphertext[j] ^ temp[j];
        }
        memcpy(previousCiphertext,currentCiphertext,blockLength);
    }
    free(temp);
    free(currentCiphertext);
    free(previousCiphertext);
    
    return result;
}

unsigned char* aes_ecb_encrypt(unsigned char* plaintext, int totalPlaintextLength,unsigned char* key, int keylength){
    unsigned char* paddedPlaintext = applyPadding(plaintext, keylength);
    int paddedPlaintextLength = getCiphertextLengthAES128(totalPlaintextLength);
    unsigned char* result = calloc(paddedPlaintextLength, sizeof(unsigned char));

    unsigned char* currentPlaintextBlock = calloc(keylength,sizeof(unsigned char));
    unsigned char* currentCiphertextBlock = calloc(keylength,sizeof(unsigned char));

    memcpy(currentPlaintextBlock,paddedPlaintext,keylength);

    AES_KEY aesKey;
    AES_set_encrypt_key(key, 128, &aesKey);

    for(int i=0;i<paddedPlaintextLength;i+=keylength){
        AES_encrypt(currentPlaintextBlock, currentCiphertextBlock, &aesKey);
        memcpy(result+i,currentCiphertextBlock, keylength);
        memcpy(currentPlaintextBlock, paddedPlaintext+i, keylength);
    }

    return result;
}

unsigned char* generate_random_aes_128_key(){
    unsigned char* result = malloc(16);
    getrandom(result,16,0);
    /*for(int j =0;j<2;j++){
        for(int i=0;i<16;i++){    
            printf("%02x",result[i]);
        }
    }   
    printf("\n");*/
    return result;
}

unsigned char* aes_128_encrypt_with_random_key(unsigned char plaintext[]){
    int numberOfBytesBeforePlaintext = (rand() % 5)+5;
    int numberOfBytesAfterPlaintext = (rand() % 5)+5;
    int modifiedPlaintextLength = strlen(plaintext) + numberOfBytesBeforePlaintext + numberOfBytesAfterPlaintext;

    unsigned char* modifiedPlaintext = calloc(modifiedPlaintextLength+1,sizeof(unsigned char));

    getrandom(modifiedPlaintext,numberOfBytesBeforePlaintext,0);
    for(int i=0;i<strlen(plaintext);i++){
        modifiedPlaintext[numberOfBytesBeforePlaintext+i] = plaintext[i];
    }
    getrandom(modifiedPlaintext+numberOfBytesBeforePlaintext+strlen(plaintext),numberOfBytesAfterPlaintext,0);

    unsigned char* initializationVector = generate_random_aes_128_key();
    unsigned char* key = generate_random_aes_128_key();

    int totalPlaintextLength = getCiphertextLengthAES128(modifiedPlaintextLength);

    int ecbMode = rand() % 2;
    unsigned char* result = NULL;
    if(ecbMode == 1){
        // TODO choose between CBC and ECB modes
        result = aes_ecb_encrypt(modifiedPlaintext, 
            totalPlaintextLength, key, 16);

    } else {
        result = aes_cbc_encrypt(modifiedPlaintext,
        totalPlaintextLength, initializationVector, key, 16);
    }
        /*for(int i=0;i<totalPlaintextLength;i++){    
        printf("%02x",result[i]);
    }
    printf("\n");*/
    return result;
}