/*
 * Apache module of Otono Panel: a site only hands out files of its own account.
 *
 * SymLinksIfOwnerMatch looks at a link before the file is opened. An account that swaps the link in
 * between gets another account's file. This filter asks the opened file itself for its owner, so there
 * is nothing left to swap: a file of somebody else answers 403.
 *
 *     OtonoOwnerCheck /home /home2
 *
 * names the folders with the homes, which only root may write to. A site whose DocumentRoot is below
 * /home/<user>/ sends files of the owner of /home/<user>, and files of root that everybody may read.
 * Every other host is left alone.
 *
 * Build: docs/WEB_SERVER.md, "Files of other accounts".
 */
#include "httpd.h"
#include "http_config.h"
#include "http_core.h"
#include "http_log.h"
#include "http_protocol.h"
#include "http_request.h"
#include "util_filter.h"
#include "apr_strings.h"

AP_DECLARE_MODULE(otono_owner); /* filled at the end; also names the module in the log */

static ap_filter_rec_t *owner_filter;

/* The folders are per server; a virtual host inherits those of the main server. */
static void *create_config(apr_pool_t *p, server_rec *s)
{
    return apr_array_make(p, 2, sizeof(const char *));
}

static void *merge_config(apr_pool_t *p, void *base, void *add)
{
    return apr_array_append(p, base, add);
}

static const char *add_folder(cmd_parms *cmd, void *unused, const char *folder)
{
    apr_array_header_t *folders = ap_get_module_config(cmd->server->module_config, &otono_owner_module);
    apr_size_t len = strlen(folder);

    if (folder[0] != '/' || len < 2 || folder[len - 1] == '/') {
        return "OtonoOwnerCheck: give absolute folders, without a slash at the end";
    }
    APR_ARRAY_PUSH(folders, const char *) = folder;
    return NULL;
}

/* site_home returns the home folder the site's DocumentRoot is in, or NULL. */
static const char *site_home(request_rec *r)
{
    apr_array_header_t *folders = ap_get_module_config(r->server->module_config, &otono_owner_module);
    const char *root = ap_document_root(r);
    int i;

    for (i = 0; root && i < folders->nelts; i++) {
        const char *folder = APR_ARRAY_IDX(folders, i, const char *);
        apr_size_t len = strlen(folder);

        if (!strncmp(root, folder, len) && root[len] == '/' && root[len + 1] && root[len + 1] != '/') {
            const char *end = strchr(root + len + 1, '/');
            return end ? apr_pstrmemdup(r->pool, root, end - root) : root;
        }
    }
    return NULL;
}

/* may_send: the opened file belongs to the site's account, or to root and is readable for all. */
static int may_send(request_rec *r, const char *home, apr_file_t *file)
{
    apr_finfo_t account, opened;

    if (apr_stat(&account, home, APR_FINFO_USER, r->pool) != APR_SUCCESS
        || apr_file_info_get(&opened, APR_FINFO_USER | APR_FINFO_WPROT, file) != APR_SUCCESS) {
        return 0;
    }
    return opened.user == account.user || (opened.user == 0 && (opened.protection & APR_FPROT_WREAD));
}

static apr_status_t check_owner(ap_filter_t *f, apr_bucket_brigade *bb)
{
    request_rec *r = f->r;
    apr_file_t *checked = NULL;
    apr_bucket *b;

    for (b = APR_BRIGADE_FIRST(bb); b != APR_BRIGADE_SENTINEL(bb); b = APR_BUCKET_NEXT(b)) {
        apr_file_t *file;

        if (!APR_BUCKET_IS_FILE(b)) {
            continue;
        }
        file = ((apr_bucket_file *)b->data)->fd;
        if (file == checked) { /* a large file is several buckets */
            continue;
        }
        if (!may_send(r, f->ctx, file)) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                          "otono_owner: %s belongs to another user than the site: refused", r->filename);
            apr_brigade_cleanup(bb);
            APR_BRIGADE_INSERT_TAIL(bb, ap_bucket_error_create(HTTP_FORBIDDEN, NULL, r->pool, f->c->bucket_alloc));
            APR_BRIGADE_INSERT_TAIL(bb, apr_bucket_eos_create(f->c->bucket_alloc));
            ap_remove_output_filter(f);
            return ap_pass_brigade(f->next, bb);
        }
        checked = file;
    }
    return ap_pass_brigade(f->next, bb);
}

static void insert_filter(request_rec *r)
{
    const char *home = site_home(r);

    if (home) {
        ap_add_output_filter_handle(owner_filter, (void *)home, r, r->connection);
    }
}

/*
 * mod_autoindex opens a plain text HeaderName or ReadmeName file by its name and prints it: no filter
 * sees that file. So it gets the name of a file that is open and checked already.
 *
 * Such a file is looked up by its address, from the handler of a folder. The entries of the listing are
 * looked up as files, for which translate_name does not run: they are left alone.
 */
#define LISTING "otono-listing"
#define LISTING_TEXT "otono-listing-text"

static int mark_listing(request_rec *r)
{
    if (r->finfo.filetype == APR_DIR && site_home(r)) {
        apr_table_setn(r->notes, LISTING, "1");
    }
    return DECLINED;
}

static int mark_listing_text(request_rec *r)
{
    if (r->main && apr_table_get(r->main->notes, LISTING)) {
        apr_table_setn(r->notes, LISTING_TEXT, "1");
    }
    return DECLINED;
}

static int pin_listing_text(request_rec *r)
{
    const char *home;
    apr_file_t *file;
    apr_os_file_t fd;

    if (!apr_table_get(r->notes, LISTING_TEXT) || r->finfo.filetype != APR_REG || !(home = site_home(r))) {
        return DECLINED;
    }
    if (apr_file_open(&file, r->filename, APR_READ, APR_OS_DEFAULT, r->pool) != APR_SUCCESS
        || !may_send(r, home, file) || apr_os_file_get(&fd, file) != APR_SUCCESS) {
        return HTTP_FORBIDDEN;
    }
    r->filename = apr_psprintf(r->pool, "/proc/self/fd/%d", fd);
    return DECLINED;
}

static void register_hooks(apr_pool_t *p)
{
    /* Before every filter that reads or changes the content (SSI, compression). */
    owner_filter = ap_register_output_filter("OTONO_OWNER", check_owner, NULL, AP_FTYPE_RESOURCE - 5);
    ap_hook_insert_filter(insert_filter, NULL, NULL, APR_HOOK_LAST);
    ap_hook_handler(mark_listing, NULL, NULL, APR_HOOK_REALLY_FIRST);
    ap_hook_translate_name(mark_listing_text, NULL, NULL, APR_HOOK_REALLY_FIRST);
    ap_hook_fixups(pin_listing_text, NULL, NULL, APR_HOOK_REALLY_LAST);
}

static const command_rec commands[] = {
    AP_INIT_ITERATE("OtonoOwnerCheck", add_folder, NULL, RSRC_CONF, "folders that hold the accounts' homes"),
    {NULL}
};

module AP_MODULE_DECLARE_DATA otono_owner_module = {
    STANDARD20_MODULE_STUFF, NULL, NULL, create_config, merge_config, commands, register_hooks
};
