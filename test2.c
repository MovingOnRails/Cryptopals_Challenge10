#include <openssl/evp.h>
#include "./aes_cbc.c"

int main(int argc,char* argv[]){
    unsigned char key3[17] = "YELLOW SUBMARINE\0";
    unsigned char plaintext[161] = "YELLOW SUBMARINEYELLOW SUBMARINEYELLOW SUBMARINEYELLOW SUBMARINEYELLOW SUBMARINEYELLOW SUBMARINEYELLOW SUBMARINEYELLOW SUBMARINEYELLOW SUBMARINEYELLOW SUBMARINE\0";

    int len = 0;
    int plaintext_len = 0;
    int ciphertext_len = getCiphertextLengthAES128(160);

    unsigned char* ciphertext = aes_ecb_encrypt(plaintext,160,key3);



    unsigned char* plaintextOut = calloc(ciphertext_len,sizeof(unsigned char));
    EVP_CIPHER_CTX *ctx;
    ctx = EVP_CIPHER_CTX_new();
    if(EVP_DecryptInit_ex(ctx, EVP_aes_128_ecb(),NULL, key3, NULL) != 1)return -1;
    if(EVP_DecryptUpdate(ctx, plaintextOut, &len, ciphertext, ciphertext_len) != 1) return -1;
    if(EVP_DecryptFinal_ex(ctx, plaintextOut + len, &len) != 1){
        return -1;
    }
    EVP_CIPHER_CTX_free(ctx);
    for(int i=0;i<ciphertext_len;i++){
        printf("%c",plaintextOut[i]);
    }
    printf("\n");
    return 0;
}