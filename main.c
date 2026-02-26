#include <stdlib.h>
#include <stdio.h> 
#include <string.h> 
#include <openssl/aes.h>
#include "./aes_cbc.c"

int main(int argc,char* argv[]){
    char plaintext1[17] = "this is a test!!\0";
    unsigned char* initializationVector1 = calloc(16, sizeof(unsigned char));
    char key1[17] = "YELLOW SUBMARINE\0";
    int blockLength1 = 16;

    unsigned char* ciphertext1 = aes_cbc_encrypt(plaintext1, strlen(plaintext1), initializationVector1, key1, blockLength1);

    /*AES_KEY aesKey;
    AES_set_decrypt_key(key,128,&aesKey);
    unsigned char* decryptedPlaintext = calloc(16,sizeof(unsigned char));
    AES_decrypt(ciphertext, decryptedPlaintext, &aesKey);*/

    unsigned char* decryptedPlaintext1 = aes_cbc_decrypt(ciphertext1, strlen(plaintext1), initializationVector1, key1, blockLength1);
    printf("--------test1--------\n");
    for(int i=0;i<strlen(plaintext1);i++){
        printf("%c",decryptedPlaintext1[i]);
    }
    printf("\n");
// ----------------------------------------------------------------------------------------------------------
    char plaintext2[33] = "this is a test!!this is a test!!\0";
    unsigned char* initializationVector2 = calloc(32, sizeof(unsigned char));
    char key2[33] = "YELLOW SUBMARINEYELLOW SUBMARINE\0";
    int blockLength2 = 32;

    unsigned char* ciphertext2 = aes_cbc_encrypt(plaintext2, strlen(plaintext2), initializationVector2, key2, blockLength2);
    unsigned char* decryptedPlaintext2 = aes_cbc_decrypt(ciphertext2, strlen(plaintext2), initializationVector2, key2, blockLength2);
    printf("--------test2--------\n");
    for(int i=0;i<strlen(plaintext2);i++){
        printf("%c",decryptedPlaintext2[i]);
    }
    printf("\n");   
 // ----------------------------------------------------------------------------------------------------------
    char plaintext3[10] = "this is a\0";
    unsigned char* initializationVector3 = calloc(16, sizeof(unsigned char));
    char key3[16] = "YELLOW SUBMARINE\0";
    int blockLength3 = 16;
    int plaintextLength3 = strlen(plaintext3);

    unsigned char* ciphertext3 = aes_cbc_encrypt(plaintext3, plaintextLength3, initializationVector3, key3, blockLength3);


    /*AES_KEY aesKey3;
    AES_set_decrypt_key(key3,128,&aesKey3);
    unsigned char* decryptedPlaintext3 = calloc(16,sizeof(unsigned char));
    AES_decrypt(ciphertext3, decryptedPlaintext3, &aesKey3);*/
    unsigned char* decryptedPlaintext3 = aes_cbc_decrypt(ciphertext3, strlen(plaintext3), initializationVector3, key3, blockLength3);

    printf("--------test3--------\n");
    for(int i=0;i<strlen(plaintext3);i++){
        printf("%c",decryptedPlaintext3[i]);
    }
    printf("\n");       
}