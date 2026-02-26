#include <string.h>

#include <openssl/aes.h>
#include "../Challenge9/padding.c"

/*  c1 = AESe(xor(p1, IV), key)
*   c2 = AESe(xor(p2, c1), key)
*   c3 = AESe(xor(p3, c2), key)
*   ...
*   cn = AESe(xor(pn,cn-1). key)
*/
unsigned char* aes_cbc_encrypt(unsigned char* plaintext, int plaintextLength, unsigned char* initializationVector,unsigned char* key, int keylength){

    unsigned char testplaintext[15] = "this is a test!";
    plaintext = testplaintext;
    int paddingLength = keylength - (strlen(plaintext) % keylength);
    int paddedPlaintextLength = strlen(plaintext)+paddingLength;

    unsigned char* paddedPlaintext = applyPadding(plaintext,keylength);
    unsigned char* result = calloc(paddedPlaintextLength,sizeof(unsigned char));

    unsigned char* previousCiphertext = initializationVector;

    unsigned char* currentPlaintext = calloc(keylength,sizeof(unsigned char));
    unsigned char* xorString = calloc(keylength,sizeof(unsigned char));
    unsigned char* ciphertext = calloc(keylength,sizeof(unsigned char));


    AES_KEY aesKey;
    AES_set_encrypt_key(key, 128, &aesKey);

    // currentPlaintext = paddedPlaintext[0:keysize]
    for(int i=0;i<keylength;i++){
        currentPlaintext[i] = paddedPlaintext[i];
    }

    int test = strlen(paddedPlaintext);
    for(int i=0;i<strlen(paddedPlaintext);i+=keylength){
        
        // temp = xor(pn, cn-1)
        for(int j=0;j<keylength;j++){
            xorString[j] = currentPlaintext[j] ^ previousCiphertext[j];
        }
        
        // cn = AESe(temp, key)
        AES_encrypt(xorString, ciphertext, &aesKey);

        // pn = pn+1
        for(int j=0;j<keylength;j++){
            currentPlaintext[j] = paddedPlaintext[i+keylength+j];
        }
        
        // cn-1 = cn
        previousCiphertext = ciphertext;

        for(int j=0;j<keylength;j++){
            result[i+j] = ciphertext[j];
        }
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
    AES_set_encrypt_key(key, 128, &aesKey);

    for(int i=0;i<blockLength;i++){
        previousCiphertext[i] = initializationVector[i];
    }

    for(int i=0;i<ciphertextLength;i+=blockLength){
        for(int j=0;j<blockLength;j++){
            currentCiphertext[j] = ciphertext[i+j];
        }

        AES_decrypt(currentCiphertext, temp, &aesKey);
        for(int j=0;j<blockLength;j++){
            result[i+j] = previousCiphertext[j] ^ temp[j];
        }
        for(int j=0;j<blockLength;j++){
            previousCiphertext[j] = currentCiphertext[j];
        }
    }
    free(temp);
    free(currentCiphertext);
    free(previousCiphertext);
    
    return result;
}