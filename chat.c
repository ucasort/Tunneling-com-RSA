#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <curl/curl.h>
#include <gmp.h>
#include <time.h>
#include <pthread.h>
#include "chat.h"

// ─── RSA ──────────────────────────────────────────────────────────────────────

typedef struct { mpz_t e, d, n; } RSA_KEY;

void rsa_gerar_chaves(RSA_KEY *key, int bits) {
    mpz_t p, q, phi;
    mpz_inits(p, q, phi, NULL);
    mpz_inits(key->e, key->d, key->n, NULL);
    gmp_randstate_t state;
    gmp_randinit_mt(state);
    gmp_randseed_ui(state, time(NULL) ^ (unsigned long)pthread_self());
    mpz_urandomb(p, state, bits / 2);
    mpz_nextprime(p, p);
    do {
        mpz_urandomb(q, state, bits / 2);
        mpz_nextprime(q, q);
    } while (mpz_cmp(p, q) == 0);
    mpz_mul(key->n, p, q);
    mpz_sub_ui(p, p, 1);
    mpz_sub_ui(q, q, 1);
    mpz_mul(phi, p, q);
    mpz_set_ui(key->e, 65537);
    mpz_invert(key->d, key->e, phi);
    mpz_clears(p, q, phi, NULL);
    gmp_randclear(state);
}

void cifrar_byte(mpz_t resultado, unsigned char byte, const CHAVE_PUBLICA *pub) {
    mpz_t e, n, m;
    mpz_inits(e, n, m, NULL);
    mpz_set_str(e, pub->e, 10);
    mpz_set_str(n, pub->n, 10);
    mpz_set_ui(m, byte);
    mpz_powm(resultado, m, e, n);
    mpz_clears(e, n, m, NULL);
}

unsigned char decifrar_byte(const mpz_t cifrado, const RSA_KEY *key) {
    mpz_t m;
    mpz_init(m);
    mpz_powm(m, cifrado, key->d, key->n);
    unsigned char byte = (unsigned char)mpz_get_ui(m);
    mpz_clear(m);
    return byte;
}

// ─── GLOBALS ──────────────────────────────────────────────────────────────────

static RSA_KEY minha_chave;
static CONFIG config;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;

// ─── SERVIDOR HTTP ────────────────────────────────────────────────────────────

char *ler_corpo_dinamico(SOCKET sock) {
    char buf[4096] = {0};
    int total = 0, n;
    int content_len = 0;
    char *corpo = NULL;

    while (total < (int)sizeof(buf) - 1) {
        n = recv(sock, buf + total, sizeof(buf) - total - 1, 0);
        if (n <= 0) break;
        total += n;
        buf[total] = '\0';
        if (strstr(buf, "\r\n\r\n")) break;
    }

    char *cl = strstr(buf, "Content-Length:");
    if (cl) content_len = atoi(cl + 15);

    char *inicio = strstr(buf, "\r\n\r\n");
    if (!inicio) return calloc(1, 1);
    inicio += 4;

    corpo = calloc(content_len + 1, 1);
    int ja_lido = total - (inicio - buf);
    memcpy(corpo, inicio, ja_lido);

    while (ja_lido < content_len) {
        n = recv(sock, corpo + ja_lido, content_len - ja_lido, 0);
        if (n <= 0) break;
        ja_lido += n;
    }
    corpo[ja_lido] = '\0';
    return corpo;
}

void enviar_resposta(SOCKET sock, const char *status, const char *corpo) {
    char resp[512];
    snprintf(resp, sizeof(resp),
        "HTTP/1.1 %s\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\n\r\n%s",
        status, strlen(corpo), corpo);
    send(sock, resp, strlen(resp), 0);
}

void processar_chave(SOCKET sock, const char *corpo) {
    pthread_mutex_lock(&mutex);
    char *e_ptr = strstr(corpo, "e=");
    char *n_ptr = strstr(corpo, "&n=");
    if (e_ptr && n_ptr) {
        int e_len = n_ptr - (e_ptr + 2);
        strncpy(config.chave_parceiro.e, e_ptr + 2, e_len);
        config.chave_parceiro.e[e_len] = '\0';
        strcpy(config.chave_parceiro.n, n_ptr + 3);
        config.chave_recebida = 1;
        printf("\n[sistema] Chave do parceiro recebida!\n> ");
        fflush(stdout);
    }
    pthread_mutex_unlock(&mutex);
    enviar_resposta(sock, "200 OK", "ok");
}

void processar_mensagem(SOCKET sock, const char *corpo) {
    char copia[65536];
    strncpy(copia, corpo, sizeof(copia) - 1);
    char decifrado[1024] = {0};
    int idx = 0;
    char *token = strtok(copia, ",");
    while (token && idx < 1023) {
        mpz_t c;
        mpz_init_set_str(c, token, 10);
        decifrado[idx++] = decifrar_byte(c, &minha_chave);
        mpz_clear(c);
        token = strtok(NULL, ",");
    }
    decifrado[idx] = '\0';
    printf("\n[parceiro] %s\n> ", decifrado);
    fflush(stdout);
    enviar_resposta(sock, "200 OK", "ok");
}

void *thread_servidor(void *arg) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2,2), &wsa);

    SOCKET server_sock = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(server_sock, SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(config.porta_minha);

    bind(server_sock, (struct sockaddr *)&addr, sizeof(addr));
    listen(server_sock, 10);
    printf("[sistema] Servidor rodando na porta %d\n", config.porta_minha);

    while (1) {
        SOCKET client_sock = accept(server_sock, NULL, NULL);
        if (client_sock == INVALID_SOCKET) continue;

        char request[128] = {0};
        recv(client_sock, request, sizeof(request) - 1, MSG_PEEK);

        char *corpo = ler_corpo_dinamico(client_sock);

        if (strstr(request, "POST /chave"))
            processar_chave(client_sock, corpo);
        else if (strstr(request, "POST /mensagem"))
            processar_mensagem(client_sock, corpo);
        else
            enviar_resposta(client_sock, "404 Not Found", "rota desconhecida");

        free(corpo);
        closesocket(client_sock);
    }
    return NULL;
}

// ─── CLIENTE HTTP ─────────────────────────────────────────────────────────────

static size_t ignorar_resposta(char *ptr, size_t size, size_t nmemb, void *data) {
    return size * nmemb;
}

void http_post(const char *rota, const char *dados) {
    CURL *curl = curl_easy_init();
    if (!curl) return;
    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d%s", config.porta_parceiro, rota);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, dados);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(dados));
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_VERBOSE, 0L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, ignorar_resposta);
    curl_easy_perform(curl);
    curl_easy_cleanup(curl);
}

void enviar_chave_publica() {
    char dados[2048];
    char e_str[512], n_str[1024];
    mpz_get_str(e_str, 10, minha_chave.e);
    mpz_get_str(n_str, 10, minha_chave.n);
    snprintf(dados, sizeof(dados), "e=%s&n=%s", e_str, n_str);
    http_post("/chave", dados);
}

void enviar_mensagem(const char *texto) {
    size_t len = strlen(texto);
    // cada byte cifrado tem no máximo 512 chars + virgula
    size_t buf_size = len * 513 + 1;
    char *cifrado = calloc(buf_size, 1);
    if (!cifrado) return;

    for (size_t i = 0; i < len; i++) {
        mpz_t c;
        mpz_init(c);
        cifrar_byte(c, (unsigned char)texto[i], &config.chave_parceiro);
        char num[512];
        mpz_get_str(num, 10, c);
        mpz_clear(c);
        if (i > 0) strcat(cifrado, ",");
        strcat(cifrado, num);
    }

    http_post("/mensagem", cifrado);
    free(cifrado);
}

// ─── THREAD INPUT ─────────────────────────────────────────────────────────────

void *thread_input(void *arg) {
    char linha[1024];
    printf("[sistema] Aguardando chave do parceiro...\n");
    while (!config.chave_recebida) Sleep(100);
    printf("[sistema] Pronto! Digite suas mensagens:\n> ");
    fflush(stdout);
    while (fgets(linha, sizeof(linha), stdin)) {
        linha[strcspn(linha, "\n")] = '\0';
        if (strlen(linha) == 0) { printf("> "); fflush(stdout); continue; }
        enviar_mensagem(linha);
        printf("> ");
        fflush(stdout);
    }
    return NULL;
}

// ─── MAIN ─────────────────────────────────────────────────────────────────────

int main(int argc, char *argv[]) {
    if (argc != 3) {
        printf("Uso: %s <minha_porta> <porta_parceiro>\n", argv[0]);
        printf("Ex:  %s 8080 8081\n", argv[0]);
        return 1;
    }
    config.porta_minha    = atoi(argv[1]);
    config.porta_parceiro = atoi(argv[2]);
    config.chave_recebida = 0;

    printf("[sistema] Gerando chaves RSA...\n");
    rsa_gerar_chaves(&minha_chave, 1024);
    printf("[sistema] Chaves geradas!\n");

    pthread_t t_servidor, t_input;
    pthread_create(&t_servidor, NULL, thread_servidor, NULL);
    Sleep(1000);

    printf("[sistema] Enviando chave publica para porta %d...\n", config.porta_parceiro);
    for (int i = 0; i < 10; i++) {
        enviar_chave_publica();
        if (config.chave_recebida) break;
        Sleep(1000);
    }

    pthread_create(&t_input, NULL, thread_input, NULL);
    pthread_join(t_input, NULL);
    return 0;
}