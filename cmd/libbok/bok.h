/* Bok as a library. See section 12 of doc/DESIGN.md.
 *
 * Texts are UTF-8 and end with a zero byte. Arguments are only read during the call. Each
 * returned text belongs to the caller, who releases it with bok_free. Later versions can add fields
 * to the JSON objects without a new BOK_INTERFACE, so ignore unknown ones.
 *
 * All functions may be called from any thread. bok_start, bok_start_names, bok_stop, bok_check,
 * bok_reload, bok_names, bok_enroll_request, bok_enroll_open and bok_invite_open take noticeable
 * time, bok_wait blocks until the node ends, and bok_update_wait until something happens, so none
 * of them belongs on a user interface thread. */
#ifndef BOK_H
#define BOK_H

#define BOK_INTERFACE 1

#ifdef __cplusplus
extern "C" {
#endif

/* Versions of Bok, Nebula and this interface as JSON. */
char *bok_version(void);

/* Checks a configuration without starting it. Returns JSON. keys is the content of a key
 * file. pki is NULL or JSON with the PEM texts "ca", "cert" and "key", which replace the
 * options of the same name. */
char *bok_check(const char *config, const char *keys, const char *pki);

/* Starts a node. Returns NULL when it runs, otherwise an error text. tun_fd belongs to
 * the library from this call on, also after an error. log_fd stays with the caller, -1
 * means no log. */
char *bok_start(const char *config, const char *keys, const char *pki, int tun_fd, int log_fd);

/* Starts a node like bok_start, which also fetches the names of hosts. names is the text that
 * bok_names returned in "stored" for this network, or NULL. names_fd is one end of a pair of
 * sockets (AF_UNIX, SOCK_SEQPACKET). It belongs to the library from this call on, also after an
 * error. -1 means that the node answers no lookups. */
char *bok_start_names(const char *config, const char *keys, const char *pki, const char *names,
                      int tun_fd, int log_fd, int names_fd);

/* Waits for the end of the node that is starting, running or stopping now. Without one it
 * returns at once. Returns the reason if this node, or without one the node started last,
 * has ended because of an error, otherwise NULL. */
char *bok_wait(void);

/* Stops the node. Returns when everything is closed. Harmless at any time. */
void bok_stop(void);

/* To be called after a change of the network. Connections that no longer work are replaced.
 * Harmless without a node and without a change. Returns at once. */
void bok_rebind(void);

/* Replaces the configuration of the running node. Returns NULL on success, otherwise an
 * error text. A refused configuration changes nothing. */
char *bok_reload(const char *config, const char *keys, const char *pki);

/* State of the node as JSON. */
char *bok_status(void);

/* The known hosts as JSON. With config, pki and names as for bok_start_names it does not depend on
 * a node, and pki may leave out the key. If all three are NULL or empty, it is the state of the
 * node that is running or was the last to run, or the code "no_names" if that one was not started
 * with bok_start_names. */
char *bok_names(const char *config, const char *pki, const char *names);

/* Tells the running node which settings it uses and lets it ask for updates. To be called after
 * each start, and again when ask or problem has changed. used, seen and problem_with are times as
 * in "created", or NULL. ask is 1 if the user allows updates, otherwise 0. problem is NULL or
 * says why the update of the time problem_with is not in use. Returns NULL or an error text. */
char *bok_update_begin(const char *used, const char *seen, int ask,
                       const char *problem, const char *problem_with);

/* Waits for the next event of the node and returns it as JSON. Returns NULL when the node ends, and
 * at once without one. An update contains private keys. */
char *bok_update_wait(void);

/* A new network key, one line. */
char *bok_generate_network_key(void);

/* A new key pair for a node as JSON. */
char *bok_generate_node_keys(void);

/* Creates a request to join a network or to renew a certificate. node_key is the PEM text of
 * an existing private key, or NULL for a new one. Returns JSON. Its field "state" contains
 * private keys. */
char *bok_enroll_request(const char *name, const char *node_key);

/* Opens the reply to a request. known_ca contains the CA certificates of the network as PEM.
 * NULL means that the network is new. The field "known" is then false, and the result must
 * not be trusted before the user has compared "ca_check" with the administrator. Returns
 * JSON with private keys. */
char *bok_enroll_open(const char *state, const char *reply, const char *known_ca);

/* Opens an invitation to join a network. scanned is 1 if the text comes directly from the
 * camera, otherwise 0, and it must be encrypted then. password is NULL if there is none.
 * known_ca as for bok_enroll_open. Returns JSON with private keys. */
char *bok_invite_open(const char *invitation, int scanned, const char *password, const char *known_ca);

/* Releases a returned text. NULL is allowed. */
void bok_free(char *s);

#ifdef __cplusplus
}
#endif

#endif
