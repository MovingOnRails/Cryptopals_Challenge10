#include <stdlib.h>
#include <stdio.h> 
#include <string.h> 
#include <openssl/aes.h>
#include "./aes_cbc.c"

int main(int argc,char* argv[]){
    char plaintext[17] = "this is a test!!\0";
    unsigned char* initializationVector = calloc(16, sizeof(unsigned char));
    char key[17] = "YELLOW SUBMARINE\0";

    unsigned char* ciphertext = aes_cbc_encrypt(plaintext, strlen(plaintext), initializationVector, key, 16);

    AES_KEY aesKey;
    AES_set_decrypt_key(key,128,&aesKey);
    unsigned char* decryptedPlaintext = calloc(16,sizeof(unsigned char));
    AES_decrypt(ciphertext, decryptedPlaintext, &aesKey);

    //unsigned char* decryptedPlaintext = aes_cbc_decrypt(ciphertext, strlen(plaintext), initializationVector, key, 16);

    for(int i=0;i<strlen(plaintext);i++){
        printf("%c",decryptedPlaintext[i]);
    }
    printf("\n");
    return 0;
}


/*unsigned char plaintext[16] = "YELLOW SUBMARINE";

unsigned char key[16] = "AAAAAAAAAAAAAAAA";

int main(int argc, char* argv[]){

        unsigned char* ciphertext = calloc(16, sizeof(unsigned int));

        //----------------------------USING EVP----------------------------

        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        int len = 0, ciphertext_len = 0;
        if( 1 != EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(),NULL, key, NULL))return 1;
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        if( 1 != EVP_EncryptUpdate(ctx,ciphertext,&len,plaintext,16))return 1;
        ciphertext_len = len;
        if(1 != EVP_EncryptFinal_ex(ctx,ciphertext+len,&len))return 1;
        ciphertext_len += len;
        EVP_CIPHER_CTX_free(ctx);


        unsigned char* decryptedPlaintext = calloc(16, sizeof(unsigned char));

        ctx = EVP_CIPHER_CTX_new();
        if(ctx == NULL)return 1;
        len = 0;
        int plaintext_len = 0;
        if( 1 != EVP_DecryptInit_ex(ctx, EVP_aes_128_ecb(),NULL,key,NULL))return 1;
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        if( 1 != EVP_DecryptUpdate(ctx,decryptedPlaintext,&len,ciphertext,16))return 1;
        plaintext_len = len;
        if( 1 != EVP_DecryptFinal_ex(ctx,decryptedPlaintext+len,&len))return 1;
        plaintext_len+=len;
        EVP_CIPHER_CTX_free(ctx);

        //----------------------------USING EVP END----------------------------

        AES_KEY aesKey;
        AES_set_encrypt_key(key, 128, &aesKey);
        AES_encrypt(plaintext, ciphertext,&aesKey);

        unsigned char* decryptedCiphertext = calloc(16,sizeof(unsigned char));
        AES_set_decrypt_key(key, 128, &aesKey);
        AES_decrypt(ciphertext, decryptedCiphertext, &aesKey);

        for(int i=0;i<16;i++){
            printf("%c",decryptedCiphertext[i]);
        }
        printf("\n");
        
}*/