/* Uses the library from C and C++, only on this process's own memory (hard rules). */

#include "mat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define pid() ((int32_t)GetCurrentProcessId())
#else
#include <unistd.h>
#define pid() ((int32_t)getpid())
#endif

#define CHECK(what)                                                                     \
    do {                                                                                \
        if (!(what)) {                                                                  \
            fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #what, mat_last_error()); \
            exit(1);                                                                    \
        }                                                                               \
    } while (0)
#define OK(call) CHECK((call) == MAT_OK)

static uint64_t address(const volatile void *p) { return (uint64_t)(uintptr_t)p; }

struct player {
    int32_t health;
    float speed;
    const char *name;
};
static struct player player = {7341, 1.5f, "Alice"};
static struct player *volatile current = &player;

static void reads_and_writes(const MatTarget *self) {
    struct player read;
    OK(mat_read(self, address(&player), &read, sizeof read));
    CHECK(read.health == 7341 && read.speed == 1.5f);
    uint64_t at = 0;
    OK(mat_read_pointer(self, address(&current), &at));
    CHECK(at == address(&player));
    char *name = NULL;
    OK(mat_read_text(self, address(player.name), 100, &name));
    CHECK(strcmp(name, "Alice") == 0);
    mat_text_free(name);

    char expr[64];
    snprintf(expr, sizeof expr, "[0x%llx]+0x4", (unsigned long long)address(&current));
    OK(mat_resolve(self, expr, &at));
    CHECK(at == address(&player.speed));
    MatAddrs *path = NULL;
    OK(mat_resolve_path(self, expr, &path));
    CHECK(path->len == 2 && path->items[0] == address(&current) && path->items[1] == at);
    mat_addrs_free(path);

    int32_t health = 500;
    OK(mat_write(self, address(&player.health), &health, sizeof health));
    CHECK(*(volatile int32_t *)&player.health == 500);

    MatRead reads[2] = {{address(&player), &read, sizeof read, 0}, {16, &health, sizeof health, 0}};
    OK(mat_read_many(self, reads, 2));
    CHECK(reads[0].done == sizeof read && read.health == 500 && reads[1].done == 0);
    bool readable[4] = {true, true, true, true};
    OK(mat_read_holes(self, 16, &health, readable, 4));
    CHECK(!readable[0] && health == 0);
}

static void wrong_arguments_are_errors(MatTarget *self) {
    int32_t into = 1;
    uint64_t at = 0;
    CHECK(mat_read(NULL, 16, &into, sizeof into) == MAT_INVALID);
    CHECK(strcmp(mat_last_error(), "target is null") == 0);
    CHECK(mat_read(self, address(&player), NULL, 4) == MAT_INVALID);
    CHECK(mat_read(self, 16, &into, sizeof into) == MAT_UNREADABLE);
    CHECK(mat_resolve(self, "[0x10", &at) == MAT_PARSE);
    CHECK(mat_resolve(self, NULL, &at) == MAT_INVALID);
    CHECK(mat_resolve(self, "no-such-module.dll+1", &at) == MAT_NOT_FOUND);
    MatTarget *other = NULL;
    CHECK(mat_open_process(0, &other) == MAT_INVALID && other == NULL);
    CHECK(mat_open_process(pid(), NULL) == MAT_INVALID);
    CHECK(mat_find_process("no such program", &other) == MAT_NOT_FOUND);
    CHECK(mat_open_dump("no/such/file.bin", &other) == MAT_IO);
    CHECK(mat_target_set_pointer_size(self, 5) == MAT_INVALID);
    mat_target_free(NULL);
    mat_map_free(NULL);
    mat_text_free(NULL);
    CHECK(mat_target_pid(NULL) == 0 && !mat_target_is_running(NULL));
}

static void maps_and_patches(const MatTarget *self) {
    MatMap *map = NULL;
    OK(mat_map_new(self, &map));
    size_t regions = 0, modules = 0;
    CHECK(mat_map_regions(map, &regions) != NULL && regions > 5);
    const MatModule *first = mat_map_modules(map, &modules);
    CHECK(first != NULL && modules > 1);
    const MatModule *own = mat_map_module_at(map, address(&player));
    CHECK(own != NULL);
    const MatModule *named = NULL;
    OK(mat_map_module(map, own->name, &named));
    CHECK(named == own);
    const MatRegion *region = mat_map_region_at(map, address(&player));
    CHECK(region != NULL && region->writable && mat_map_region_at(map, 16) == NULL);
    char *label = NULL;
    OK(mat_map_label(map, own->base + 16, &label));
    CHECK(strstr(label, "+0x10") != NULL);
    mat_text_free(label);

    const char *library = NULL;
    for (size_t i = 0; i < modules; i++) {
        if (strncmp(first[i].name, "libc.so", 7) == 0 || strcmp(first[i].name, "ntdll.dll") == 0) {
            library = first[i].name;
        }
    }
    CHECK(library != NULL);
    MatSymbols *symbols = NULL;
    OK(mat_symbols(self, map, library, &symbols));
    CHECK(symbols->len > 100 && symbols->items[0].name[0] != 0);
    mat_symbols_free(symbols);
    mat_map_free(map);

    static volatile uint8_t code[4] = {1, 2, 3, 4};
    const uint8_t old_bytes[2] = {1, 2}, new_bytes[2] = {9, 8};
    MatPatch wrong = {address(code) + 1, old_bytes, new_bytes, 2};
    MatPatch part = {address(code), old_bytes, new_bytes, 2};
    CHECK(mat_patch(self, &wrong, 1) == MAT_MISMATCH && code[1] == 2);
#ifdef _WIN32
    CHECK(mat_patch(self, &part, 1) == MAT_UNSUPPORTED && code[0] == 1);
#else
    OK(mat_patch(self, &part, 1));
    CHECK(code[0] == 9 && code[1] == 8 && code[2] == 3);
#endif
}

static volatile uint32_t number = 0x5eadbee7u;
static char text[] = "..Mat From C";

static bool lists(const MatSession *session, const MatTarget *self, uint64_t at) {
    bool found = false;
    for (uint64_t offset = 0; !found; offset += 100) {
        MatHits *hits = NULL;
        OK(mat_scan_page(session, self, offset, 100, &hits));
        for (size_t i = 0; i < hits->len; i++) {
            found = found || (hits->items[i].at == at && hits->items[i].value_type == MAT_U32
                              && hits->items[i].size == 4 && hits->items[i].now != NULL);
        }
        size_t len = hits->len;
        mat_hits_free(hits);
        if (len == 0) break;
    }
    return found;
}

static void scans(const MatTarget *self, const char *folder) {
    MatSession *session = NULL;
    OK(mat_session_temporary(&session));
    MatProgress *progress = mat_progress_new();
    MatCondition eq;
    memset(&eq, 0, sizeof eq);
    eq.name = "eq";
    eq.value = "0x5eadbee7";
    eq.type_name = "u32";
    MatSearch search;
    memset(&search, 0, sizeof search);
    search.progress = progress;
    OK(mat_scan_start(session, self, &eq, &search));
    CHECK(mat_progress_done(progress) > 0
          && mat_progress_done(progress) == mat_progress_total(progress));
    CHECK(lists(session, self, address(&number)));
    number = 77;
    eq.value = "77";
    OK(mat_scan_filter(session, self, &eq, NULL));
    CHECK(lists(session, self, address(&number)));
    OK(mat_scan_undo(session));
    CHECK(mat_scan_count(session) > 0);

    eq.name = "sideways";
    CHECK(mat_scan_filter(session, self, &eq, NULL) == MAT_INVALID);
    CHECK(mat_scan_filter(session, self, NULL, NULL) == MAT_INVALID);
    search.scope = 9;
    eq.name = "eq";
    CHECK(mat_scan_start(session, self, &eq, &search) == MAT_INVALID);
    search.scope = MAT_SCOPE_WRITABLE;
    mat_progress_cancel(progress);
    CHECK(mat_scan_start(session, self, &eq, &search) == MAT_CANCELLED);
    CHECK(mat_scan_count(session) > 0);
    mat_progress_free(progress);
    mat_session_free(session);

    char path[1024];
    snprintf(path, sizeof path, "%s/bindings-test-%ld.mat", folder, (long)pid());
    OK(mat_session_open(path, &session));
    CHECK(mat_scan_undo(session) == MAT_INVALID);
    mat_session_free(session);
    CHECK(remove(path) == 0);
}

static bool holds(MatAddrs *list, uint64_t at) {
    bool found = false;
    for (size_t i = 0; i < list->len; i++) found = found || list->items[i] == at;
    mat_addrs_free(list);
    return found;
}

static void searches(const MatTarget *self) {
    MatAddrs *found = NULL;
    text[2] = 'M';
    OK(mat_find_text(self, "mat from c", false, true, NULL, &found));
    CHECK(holds(found, address(text) + 2));
    OK(mat_find(self, "4D 61 74 20 ?? 72", NULL, &found));
    CHECK(holds(found, address(text) + 2));
    OK(mat_find_fields(self, "u8:77 *1 u8:116", NULL, &found));
    CHECK(holds(found, address(text) + 2));
    CHECK(mat_find(self, "xyz", NULL, &found) == MAT_PARSE);
    CHECK(mat_find_text(self, "", false, false, NULL, &found) == MAT_INVALID);

    MatPointers *pointers = NULL;
    OK(mat_refs(self, address(&player) + 4, 4, NULL, &pointers));
    bool is_there = false;
    for (size_t i = 0; i < pointers->len; i++) {
        is_there = is_there || (pointers->items[i].at == address(&current)
                                && pointers->items[i].to == address(&player));
    }
    CHECK(is_there);
    mat_pointers_free(pointers);

    MatChainSearch chain;
    memset(&chain, 0, sizeof chain);
    chain.depth = 1;
    chain.max_offset = 8;
    MatTexts *chains = NULL;
    OK(mat_chains(self, address(&player) + 4, &chain, NULL, &chains));
    CHECK(chains->len > 0);
    uint64_t at = 0;
    OK(mat_resolve(self, chains->items[0].text, &at));
    CHECK(at == address(&player) + 4);
    const char *saved[2] = {chains->items[0].text, "[0x10]+0x8"};
    MatTexts *kept = NULL;
    OK(mat_verify_chains(self, saved, 2, at, &kept));
    CHECK(kept->len == 1 && strcmp(kept->items[0].text, saved[0]) == 0);
    mat_texts_free(kept);
    mat_texts_free(chains);
}

static void dumps(const MatTarget *self, const char *folder) {
    char path[1024];
    snprintf(path, sizeof path, "%s/bindings-test-%ld.bin", folder, (long)pid());
    MatSearch range;
    memset(&range, 0, sizeof range);
    range.scope = MAT_SCOPE_RANGE;
    range.start = address(text);
    range.end = range.start + sizeof text;
    uint64_t saved = 0;
    OK(mat_dump_write(self, path, &range, &saved));
    CHECK(saved >= 4096);
    MatTarget *dump = NULL;
    OK(mat_open_dump(path, &dump));
    char read[sizeof text];
    OK(mat_read(dump, address(text), read, sizeof read));
    CHECK(strcmp(read, text) == 0 && mat_target_pid(dump) == pid());
    CHECK(!mat_target_is_running(dump));
    CHECK(mat_write(dump, address(text), read, 1) == MAT_UNSUPPORTED);
    uint64_t at = 0;
    CHECK(mat_dump_address_of(self, 0, &at) == MAT_UNSUPPORTED);
    mat_target_free(dump);
    CHECK(remove(path) == 0);
}

/* Every function takes null for every pointer without a crash. */
static void nulls(void) {
    CHECK(mat_disassemble(NULL, 1, 1, NULL) != MAT_OK);
    mat_insns_free(NULL);
    CHECK(mat_follow(NULL, NULL, 1, NULL) != MAT_OK);
    CHECK(mat_code_refs(NULL, NULL, NULL, 1, NULL, NULL) != MAT_OK);
    mat_code_refs_free(NULL);
    CHECK(mat_make_signature(NULL, NULL, 1, 1, NULL) != MAT_OK);
    CHECK(mat_signatures(NULL, NULL, NULL, 1, NULL, NULL) != MAT_OK);
    mat_signatures_free(NULL);
    mat_text_free(NULL);
    mat_addrs_free(NULL);
    mat_texts_free(NULL);
    CHECK(mat_map_new(NULL, NULL) != MAT_OK);
    mat_map_free(NULL);
    (void)mat_map_regions(NULL, NULL);
    (void)mat_map_modules(NULL, NULL);
    CHECK(mat_map_module(NULL, NULL, NULL) != MAT_OK);
    (void)mat_map_module_at(NULL, 1);
    (void)mat_map_region_at(NULL, 1);
    CHECK(mat_map_label(NULL, 1, NULL) != MAT_OK);
    CHECK(mat_symbols(NULL, NULL, NULL, NULL) != MAT_OK);
    mat_symbols_free(NULL);
    mat_progress_free(NULL);
    (void)mat_progress_done(NULL);
    (void)mat_progress_total(NULL);
    mat_progress_cancel(NULL);
    CHECK(mat_session_open(NULL, NULL) != MAT_OK);
    CHECK(mat_session_temporary(NULL) != MAT_OK);
    mat_session_free(NULL);
    CHECK(mat_scan_start(NULL, NULL, NULL, NULL) != MAT_OK);
    CHECK(mat_scan_filter(NULL, NULL, NULL, NULL) != MAT_OK);
    CHECK(mat_scan_undo(NULL) != MAT_OK);
    (void)mat_scan_count(NULL);
    CHECK(mat_scan_page(NULL, NULL, 1, 1, NULL) != MAT_OK);
    mat_hits_free(NULL);
    CHECK(mat_find(NULL, NULL, NULL, NULL) != MAT_OK);
    CHECK(mat_find_text(NULL, NULL, false, false, NULL, NULL) != MAT_OK);
    CHECK(mat_find_fields(NULL, NULL, NULL, NULL) != MAT_OK);
    CHECK(mat_refs(NULL, 1, 1, NULL, NULL) != MAT_OK);
    mat_pointers_free(NULL);
    CHECK(mat_chains(NULL, 1, NULL, NULL, NULL) != MAT_OK);
    CHECK(mat_verify_chains(NULL, NULL, 1, 1, NULL) != MAT_OK);
    CHECK(mat_dump_write(NULL, NULL, NULL, NULL) != MAT_OK);
    CHECK(mat_dump_address_of(NULL, 1, NULL) != MAT_OK);
    CHECK(mat_open_process(1, NULL) != MAT_OK);
    CHECK(mat_find_process(NULL, NULL) != MAT_OK);
    CHECK(mat_open_dump(NULL, NULL) != MAT_OK);
    mat_target_free(NULL);
    (void)mat_target_pid(NULL);
    (void)mat_target_pointer_size(NULL);
    (void)mat_target_is_running(NULL);
    CHECK(mat_target_set_pointer_size(NULL, 1) != MAT_OK);
    CHECK(mat_processes(NULL) != MAT_OK);
    mat_processes_free(NULL);
    CHECK(mat_read(NULL, 1, NULL, 1) != MAT_OK);
    CHECK(mat_read_holes(NULL, 1, NULL, NULL, 1) != MAT_OK);
    CHECK(mat_read_many(NULL, NULL, 1) != MAT_OK);
    CHECK(mat_read_pointer(NULL, 1, NULL) != MAT_OK);
    CHECK(mat_read_text(NULL, 1, 1, NULL) != MAT_OK);
    CHECK(mat_read_wide_text(NULL, 1, 1, NULL) != MAT_OK);
    CHECK(mat_resolve(NULL, NULL, NULL) != MAT_OK);
    CHECK(mat_resolve_path(NULL, NULL, NULL) != MAT_OK);
    CHECK(mat_write(NULL, 1, NULL, 1) != MAT_OK);
    CHECK(mat_patch(NULL, NULL, 1) != MAT_OK);
    CHECK(mat_inspect(NULL, NULL, NULL, 1, 1, NULL) != MAT_OK);
    mat_rows_free(NULL);
    CHECK(mat_class_name(NULL, NULL, 1, NULL) != MAT_OK);
    CHECK(mat_classes(NULL, NULL, NULL) != MAT_OK);
    mat_classes_free(NULL);
    CHECK(mat_objects(NULL, NULL, NULL, NULL, NULL, NULL) != MAT_OK);
}

int looked_at(int x);
int looked_at(int x) { return x * 3 + player.health; }

static void types_and_code(const MatTarget *self) {
    MatMap *map = NULL;
    OK(mat_map_new(self, &map));
    const uint64_t at[2] = {address(&player), address(&player)};
    MatRows *rows = NULL;
    OK(mat_inspect(self, map, at, 2, sizeof player, &rows));
    CHECK(rows->len == sizeof player / sizeof(void *) && rows->items[0].is_same);
    CHECK(rows->items[0].name == NULL && rows->items[0].cells[1].at == at[1]);
    const MatCell *name = &rows->items[8 / sizeof(void *)].cells[0];
    CHECK(name->kind == MAT_CELL_POINTER && name->to == address(player.name));
    CHECK(strncmp(name->text, "->", 2) == 0);
    mat_rows_free(rows);
    char *class_name = text;
    OK(mat_class_name(self, map, at[0], &class_name));
    CHECK(class_name == NULL);
    MatClasses *classes = NULL;
    OK(mat_classes(self, map, &classes));
    CHECK(classes->len == 0);
    mat_classes_free(classes);
    MatAddrs *objects = NULL;
    CHECK(mat_objects(self, map, "app", "Player", NULL, &objects) == MAT_NOT_FOUND);

    const uint64_t code = (uint64_t)(uintptr_t)&looked_at;
    CHECK(looked_at(1) == 3 + player.health);
    MatInsns *insns = NULL;
    OK(mat_disassemble(self, code, 3, &insns));
    CHECK(insns->len == 3 && insns->items[0].at == code && insns->items[0].text[0] != 0);
    CHECK(insns->items[1].at == code + insns->items[0].size);
    mat_insns_free(insns);
    MatCodeRefs *refs = NULL;
    OK(mat_code_refs(self, map, NULL, address(&player), NULL, &refs));
    CHECK(refs->len > 0);
    uint64_t led = 0;
    OK(mat_follow(self, &refs->items[0].how, refs->items[0].at, &led));
    CHECK(led == address(&player));
    MatFollow wrong = refs->items[0].how;
    wrong.kind = 7;
    CHECK(mat_follow(self, &wrong, refs->items[0].at, &led) == MAT_INVALID);
    mat_code_refs_free(refs);
    char *pattern = NULL;
    OK(mat_make_signature(self, map, code, 0, &pattern));
    CHECK(strlen(pattern) > 5);
    mat_text_free(pattern);
    MatSignatures *signatures = NULL;
    OK(mat_signatures(self, map, NULL, address(&player), NULL, &signatures));
    CHECK(signatures->len > 0);
    OK(mat_follow(self, &signatures->items[0].how, signatures->items[0].at, &led));
    CHECK(led == address(&player));
    mat_signatures_free(signatures);
    mat_map_free(map);
}

int main(int argc, char **argv) {
    MatTarget *self = NULL;
    OK(mat_open_process(pid(), &self));
    CHECK(mat_target_pid(self) == pid() && mat_target_is_running(self));
    CHECK(mat_target_pointer_size(self) == sizeof(void *));
    MatProcesses *all = NULL;
    OK(mat_processes(&all));
    CHECK(all->len > 0 && all->items[0].name != NULL);
    mat_processes_free(all);
    reads_and_writes(self);
    wrong_arguments_are_errors(self);
    maps_and_patches(self);
    const char *folder = argc > 1 ? argv[1] : ".";
    scans(self, folder);
    searches(self);
    dumps(self, folder);
    types_and_code(self);
    nulls();
    mat_target_free(self);
    printf("mat %s works from here\n", mat_version());
    return 0;
}
