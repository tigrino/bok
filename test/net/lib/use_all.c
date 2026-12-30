/* Uses every function of bok.h as a C program would. Compiled and run by the tests. */
#include "bok.h"

#include <stdio.h>
#include <string.h>

#if BOK_INTERFACE != 1
#error "unexpected version of the interface"
#endif

static int failed;

/* Checks that a result contains a text, and releases it. */
static void expect(const char *what, char *result, const char *part)
{
	if (result == NULL || strstr(result, part) == NULL) {
		fprintf(stderr, "%s: %s\n", what, result ? result : "NULL");
		failed = 1;
	}
	bok_free(result);
}

static void expect_null(const char *what, char *result)
{
	if (result != NULL) {
		fprintf(stderr, "%s: %s instead of NULL\n", what, result);
		failed = 1;
	}
	bok_free(result);
}

int main(void)
{
	expect("bok_version", bok_version(), "\"interface\":1");
	expect("bok_check", bok_check("bok: {}", "", NULL), "\"code\":\"keys\"");
	expect("bok_check with NULL", bok_check(NULL, NULL, NULL), "\"code\":\"config\"");
	expect_null("bok_wait before any start", bok_wait());
	expect("bok_start", bok_start("bok: {}", "", NULL, -1, -1), "tun descriptor: bad file descriptor");
	expect_null("bok_wait after a failed start", bok_wait());
	expect("bok_reload", bok_reload("bok: {}", "", NULL), "no node is running");
	expect("bok_status", bok_status(), "\"state\":\"stopped\"");
	expect("bok_generate_network_key", bok_generate_network_key(), "bok1:");
	expect("bok_generate_node_keys", bok_generate_node_keys(), "BEGIN NEBULA X25519 PRIVATE KEY");
	expect("bok_enroll_request", bok_enroll_request("phone", NULL), "\"request\":\"bokreq1:");
	expect("bok_enroll_request with a wrong name", bok_enroll_request("", NULL), "\"code\":\"name\"");
	expect("bok_enroll_open", bok_enroll_open("", "", NULL), "\"code\":\"internal\"");
	expect("bok_invite_open", bok_invite_open("", 1, NULL, NULL), "\"code\":\"format\"");
#ifdef BOK_NAMES
	expect("bok_names", bok_names(NULL, NULL, NULL), "\"code\":\"no_names\"");
#ifdef BOK_START_NAMES
	expect("bok_start_names", bok_start_names("bok: {}", "", NULL, NULL, -1, -1, -1), "tun descriptor: bad file descriptor");
#endif
#endif
	bok_rebind();
	bok_stop();
	bok_stop();
	bok_free(NULL);
	if (!failed)
		puts("ok");
	return failed;
}
