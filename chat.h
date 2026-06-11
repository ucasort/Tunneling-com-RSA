#ifndef CHAT_H
#define CHAT_H

typedef struct {
    char e[512];
    char n[1024];
} CHAVE_PUBLICA;

typedef struct {
    int porta_minha;
    int porta_parceiro;
    CHAVE_PUBLICA chave_parceiro;
    int chave_recebida;
} CONFIG;

#endif