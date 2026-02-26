#include <stdio.h>
#include "./aes_cbc.c"

int main(int argc,char* argv[]){

    FILE* input = fopen("input.bin","rb");
    if(input == NULL)exit(EXIT_FAILURE);

    fseek(input, 0, SEEK_END);
    long fileSize = ftell(input);
    if(fileSize <= 0 || fileSize % 16 != 0){
        exit(EXIT_FAILURE);
    }
    rewind(input);

    unsigned char * ciphertext = malloc(fileSize);
    if(fread(ciphertext,sizeof(unsigned char),fileSize,input) != fileSize){
        perror("error reading the file");
        free(ciphertext);
        fclose(input);
        exit(EXIT_FAILURE);
    }
    fclose(input);

    unsigned char* initializationVector = calloc(16, sizeof(unsigned char));
    unsigned char* decryptedCyphertext = aes_cbc_decrypt(ciphertext,fileSize,initializationVector,"YELLOW SUBMARINE",16);
    for(int i=0;i<fileSize;i++){
        printf("%c",decryptedCyphertext[i]);
    }
    printf("\n");
}