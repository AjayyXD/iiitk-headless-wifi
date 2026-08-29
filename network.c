#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define USER_AGENT "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0"

void urlencode(const char *src, char *dest, size_t dest_size)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t written = 0;

    while (*src && written + 4 < dest_size)
    {
        if (isalnum((unsigned char)*src) || *src == '-' || *src == '_' || *src == '.' || *src == '~')
        {
            dest[written++] = *src;
        }
        else
        {
            dest[written++] = '%';
            dest[written++] = hex[(unsigned char)*src >> 4];
            dest[written++] = hex[(unsigned char)*src & 15];
        }
        src++;
    }
    dest[written] = '\0';
}

int main()
{
    FILE *fp;
    char buffer[1024] = {0};

    char id[16];
    char password_raw[64];
    char password_encoded[64];
    FILE* fp_id = fopen("rollnumber.txt","r");
    FILE* fp_password = fopen("password.txt","r");
    fgets(id,sizeof(id),fp_id);
    fgets(password_raw,sizeof(password_raw),fp_password);
    urlencode(password_raw,password_encoded,sizeof(password_raw));

    char get_cmd[1024];
    snprintf(get_cmd, sizeof(get_cmd),
             "curl -s -c cookie.txt -H \"User-Agent: %s\" http://neverssl.com",
             USER_AGENT);

    fp = popen(get_cmd, "r");
    if (fp == NULL)
    {
        printf("Failed to execute initial request.\n");
        return 1;
    }

    fgets(buffer, sizeof(buffer), fp);
    pclose(fp);

    char magic[64] = {0};
    int scanned = sscanf(buffer,
                         "<html><body><script language=\"JavaScript\">window.location=\"https://auth.iiitkottayam.ac.in:1442/fgtauth?%63[^\"]",
                         magic);

    if (scanned != 1 || strlen(magic) == 0)
    {
        printf("Error extracting magic token.\n");
        remove("cookie.txt");
        return 1;
    }

    printf("[+] Extracted Magic Token: %s\n", magic);

    char activate_cmd[1024];
    snprintf(activate_cmd, sizeof(activate_cmd),
             "curl -k -s -o /dev/null -b cookie.txt -c cookie.txt -H \"User-Agent: %s\" \"https://auth.iiitkottayam.ac.in:1442/fgtauth?%s\"",
             USER_AGENT, magic);

    printf("[+] Initializing token with FortiGate...\n");
    system(activate_cmd);

    char post_cmd[2048];
    snprintf(post_cmd, sizeof(post_cmd),
             "curl -k -i -b cookie.txt -c cookie.txt \"https://auth.iiitkottayam.ac.in:1442/fgtauth?%s\" "
             "-X POST "
             "-H \"Content-Type: application/x-www-form-urlencoded\" "
             "-H \"User-Agent: %s\" "
             "-H \"Origin: https://auth.iiitkottayam.ac.in:1442\" "
             "-H \"Referer: https://auth.iiitkottayam.ac.in:1442/fgtauth?%s\" "
             "--data-raw \"4Tredir=http%%3A%%2F%%2Fneverssl.com%%2F&magic=%s&username=%s&password=%s\"",
             magic, USER_AGENT, magic, magic, id, password_encoded);

    printf("[+] Authenticating...\n");
    system(post_cmd);

    remove("cookie.txt");
    return 0;
}
