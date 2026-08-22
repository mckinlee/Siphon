#include "gc_symbols.h"
#include "gc_disc.h"
#include "siphon.h"

#include <confluence/file.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void silent_log(void* userdata, const char* message) {
    (void)userdata;
    (void)message;
}

static const unsigned char expected_payload[] = {
    0x54, 0x6F, 0x77, 0x6E, 0x73, 0x68, 0x69, 0x70,
};

enum {
    VACANT_DIRECTORY_INDEX = 6,
    PORTABLE_ENTRY_COUNT = 53,
    PORTABLE_PARENT_DIRECTORY_INDEX = 2,
    PORTABLE_MIX_DIRECTORY_INDEX = 19,
    PORTABLE_FIRST_LONG_INDEX = 23,
    PORTABLE_SECOND_LONG_INDEX = 24,
};

static int copy_file(const char* source, const char* destination) {
    FILE* input = confluence_file_open(source, "rb");
    FILE* output = confluence_file_open(destination, "wb");
    if (input == NULL || output == NULL) {
        if (input != NULL) {
            fclose(input);
        }
        if (output != NULL) {
            fclose(output);
        }
        return -1;
    }

    unsigned char buffer[8192];
    int result = 0;
    for (;;) {
        size_t count = fread(buffer, 1, sizeof(buffer), input);
        if (count > 0 && fwrite(buffer, 1, count, output) != count) {
            result = -1;
            break;
        }
        if (count < sizeof(buffer)) {
            if (ferror(input)) {
                result = -1;
            }
            break;
        }
    }
    if (fclose(output) != 0) {
        result = -1;
    }
    if (fclose(input) != 0) {
        result = -1;
    }
    return result;
}

static int write_file(const char* path, const void* data, size_t size) {
    FILE* file = confluence_file_open(path, "wb");
    if (file == NULL) {
        return -1;
    }
    int wrote_all = fwrite(data, 1, size, file) == size;
    int close_result = fclose(file);
    return wrote_all && close_result == 0 ? 0 : -1;
}

static void write_be32(unsigned char* destination, uint32_t value) {
    destination[0] = (unsigned char)(value >> 24);
    destination[1] = (unsigned char)(value >> 16);
    destination[2] = (unsigned char)(value >> 8);
    destination[3] = (unsigned char)value;
}

static int write_disc_fixture(const char* path) {
    enum {
        DOL_OFFSET = 0x2500,
        FST_OFFSET = 0x2600,
        FILE_OFFSET = 0x2800,
        FILE_SIZE = FILE_OFFSET + sizeof(expected_payload),
        ENTRY_COUNT = 7,
    };
    static const char names[] = "nested\0payload.bin\0empty.bin\0..\0guard.bin\0vacant\0";
    const size_t fst_size = ENTRY_COUNT * 12 + sizeof(names);
    unsigned char* image = calloc(1, FILE_SIZE);
    if (image == NULL) {
        return -1;
    }

    memcpy(image, "SIPHON", 6);
    write_be32(image + 0x420, DOL_OFFSET);
    write_be32(image + 0x424, FST_OFFSET);
    write_be32(image + 0x428, (uint32_t)fst_size);

    unsigned char* fst = image + FST_OFFSET;
    write_be32(fst + 0, 0x01000000);
    write_be32(fst + 8, ENTRY_COUNT);
    write_be32(fst + 12, 0x01000000);
    write_be32(fst + 20, 4);
    write_be32(fst + 24, 7);
    write_be32(fst + 28, FILE_OFFSET);
    write_be32(fst + 32, (uint32_t)sizeof(expected_payload));
    write_be32(fst + 36, 19);
    write_be32(fst + 40, FILE_OFFSET + sizeof(expected_payload));
    write_be32(fst + 48, 0x01000000 | 29);
    write_be32(fst + 56, VACANT_DIRECTORY_INDEX);
    write_be32(fst + 60, 32);
    write_be32(fst + 64, FILE_OFFSET);
    write_be32(fst + 68, (uint32_t)sizeof(expected_payload));
    write_be32(fst + 72, 0x01000000 | 42);
    write_be32(fst + 80, ENTRY_COUNT);
    memcpy(fst + ENTRY_COUNT * 12, names, sizeof(names));
    memcpy(image + FILE_OFFSET, expected_payload, sizeof(expected_payload));

    int result = write_file(path, image, FILE_SIZE);
    free(image);
    return result;
}

static int write_portable_name_disc_fixture(const char* path) {
    enum {
        DOL_OFFSET = 0x2500,
        FST_OFFSET = 0x2600,
        FILE_OFFSET = 0x3000,
        FILE_SIZE = FILE_OFFSET + PORTABLE_ENTRY_COUNT,
    };
    static const char invalid_bytes[] = { 'a', '?', 0x01, (char)0x80, '\0' };
    static const char* const names[PORTABLE_ENTRY_COUNT] = {
        "", ".", ".. ", "guard.bin", "name.", "name ", "NUL.txt", "con", "COM1.bin", "lPt9", "/",
        "~2F", invalid_bytes, "Readme", "README", "a?", "A?", "same", "same", "mix", "inside.bin",
        "MIX", "", NULL, NULL, "NUL .txt", "file\\name", "...",
        "PRN", "AUX", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1",
        "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "COM\xC2\xB9", "LPT\xC2\xB2",
        "d\x7F", "<>:\"|?*", "branch", "BRANCH", "leaf.bin",
    };
    char long_name[101];
    memset(long_name, 0x80, sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';

    size_t string_table_size = 0;
    for (uint32_t i = 1; i < PORTABLE_ENTRY_COUNT; i++) {
        const char* name = names[i] != NULL ? names[i] : long_name;
        string_table_size += strlen(name) + 1;
    }
    size_t fst_size = PORTABLE_ENTRY_COUNT * 12 + string_table_size;
    unsigned char* image = calloc(1, FILE_SIZE);
    if (image == NULL) {
        return -1;
    }

    memcpy(image, "SIPHON", 6);
    write_be32(image + 0x420, DOL_OFFSET);
    write_be32(image + 0x424, FST_OFFSET);
    write_be32(image + 0x428, (uint32_t)fst_size);

    unsigned char* fst = image + FST_OFFSET;
    write_be32(fst, 0x01000000);
    write_be32(fst + 8, PORTABLE_ENTRY_COUNT);
    unsigned char* strings = fst + PORTABLE_ENTRY_COUNT * 12;
    uint32_t name_offset = 0;
    for (uint32_t i = 1; i < PORTABLE_ENTRY_COUNT; i++) {
        unsigned char* entry = fst + i * 12;
        const char* name = names[i] != NULL ? names[i] : long_name;
        size_t name_length = strlen(name);
        int is_directory = i == PORTABLE_PARENT_DIRECTORY_INDEX || i == PORTABLE_MIX_DIRECTORY_INDEX || i == 51;
        write_be32(entry, (is_directory ? 0x01000000 : 0) | name_offset);
        if (is_directory) {
            write_be32(entry + 4, 0);
            write_be32(entry + 8, i == PORTABLE_PARENT_DIRECTORY_INDEX ? 4 : (i == 51 ? 53 : 21));
        } else {
            write_be32(entry + 4, FILE_OFFSET + i);
            write_be32(entry + 8, 1);
            image[FILE_OFFSET + i] = (unsigned char)i;
        }
        memcpy(strings + name_offset, name, name_length + 1);
        name_offset += (uint32_t)name_length + 1;
    }

    int result = write_file(path, image, FILE_SIZE);
    free(image);
    return result;
}

static int write_unterminated_name_disc_fixture(const char* path) {
    enum {
        FST_OFFSET = 0x2600,
        FILE_OFFSET = 0x2800,
        FILE_SIZE = FILE_OFFSET + 1,
        ENTRY_COUNT = 2,
        FST_SIZE = ENTRY_COUNT * 12 + 1,
    };
    unsigned char* image = calloc(1, FILE_SIZE);
    if (image == NULL) {
        return -1;
    }
    memcpy(image, "SIPHON", 6);
    write_be32(image + 0x420, 0x2500);
    write_be32(image + 0x424, FST_OFFSET);
    write_be32(image + 0x428, FST_SIZE);
    unsigned char* fst = image + FST_OFFSET;
    write_be32(fst, 0x01000000);
    write_be32(fst + 8, ENTRY_COUNT);
    write_be32(fst + 12, 0);
    write_be32(fst + 16, FILE_OFFSET);
    write_be32(fst + 20, 1);
    fst[ENTRY_COUNT * 12] = 'x';
    image[FILE_OFFSET] = 0x5A;
    int result = write_file(path, image, FILE_SIZE);
    free(image);
    return result;
}

static int write_short_fst_disc_fixture(const char* path) {
    enum {
        FST_OFFSET = 0x2600,
        FILE_SIZE = FST_OFFSET + 12,
    };
    unsigned char* image = calloc(1, FILE_SIZE);
    if (image == NULL) {
        return -1;
    }
    memcpy(image, "SIPHON", 6);
    write_be32(image + 0x420, 0x2500);
    write_be32(image + 0x424, FST_OFFSET);
    write_be32(image + 0x428, 12);
    unsigned char* fst = image + FST_OFFSET;
    write_be32(fst, 0x01000000);
    write_be32(fst + 8, 2);
    int result = write_file(path, image, FILE_SIZE);
    free(image);
    return result;
}

static int write_out_of_range_name_disc_fixture(const char* path) {
    enum {
        FST_OFFSET = 0x2600,
        FILE_OFFSET = 0x2800,
        FILE_SIZE = FILE_OFFSET + 1,
        ENTRY_COUNT = 2,
        FST_SIZE = ENTRY_COUNT * 12 + 1,
    };
    unsigned char* image = calloc(1, FILE_SIZE);
    if (image == NULL) {
        return -1;
    }
    memcpy(image, "SIPHON", 6);
    write_be32(image + 0x420, 0x2500);
    write_be32(image + 0x424, FST_OFFSET);
    write_be32(image + 0x428, FST_SIZE);
    unsigned char* fst = image + FST_OFFSET;
    write_be32(fst, 0x01000000);
    write_be32(fst + 8, ENTRY_COUNT);
    write_be32(fst + 12, 1);
    write_be32(fst + 16, FILE_OFFSET);
    write_be32(fst + 20, 1);
    fst[ENTRY_COUNT * 12] = '\0';
    image[FILE_OFFSET] = 0x5A;
    int result = write_file(path, image, FILE_SIZE);
    free(image);
    return result;
}

static int set_path(char* destination, size_t capacity, const char* directory, const char* name) {
    int length = snprintf(destination, capacity, "%s/%s", directory, name);
    return length >= 0 && (size_t)length < capacity ? 0 : -1;
}

static int file_size_is(const char* path, long expected) {
    FILE* file = confluence_file_open(path, "rb");
    if (file == NULL) {
        return 0;
    }
    int seek_result = fseek(file, 0, SEEK_END);
    long size = ftell(file);
    int close_result = fclose(file);
    return seek_result == 0 && size == expected && close_result == 0;
}

static int file_exists(const char* path) {
    FILE* file = confluence_file_open(path, "rb");
    if (file == NULL) {
        return 0;
    }
    fclose(file);
    return 1;
}

static int file_matches(const char* path, const void* expected, size_t expected_size) {
    FILE* file = confluence_file_open(path, "rb");
    if (file == NULL) {
        return 0;
    }
    unsigned char* actual = malloc(expected_size > 0 ? expected_size : 1);
    if (actual == NULL) {
        fclose(file);
        return 0;
    }
    int matches = fread(actual, 1, expected_size, file) == expected_size &&
                  fgetc(file) == EOF && memcmp(actual, expected, expected_size) == 0;
    free(actual);
    if (fclose(file) != 0) {
        matches = 0;
    }
    return matches;
}

static int long_component_matches(const char* component, uint32_t index) {
    char suffix[11];
    snprintf(suffix, sizeof(suffix), "~i%08X", index);
    size_t length = strlen(component);
    if (length != 253 || strcmp(component + 243, suffix) != 0) {
        return 0;
    }
    for (size_t offset = 0; offset < 243; offset += 3) {
        if (memcmp(component + offset, "~80", 3) != 0) {
            return 0;
        }
    }
    return 1;
}

static int portable_entries_match(GCDisc* disc) {
    static const char* const expected[PORTABLE_ENTRY_COUNT] = {
        "",
        "~2E",
        "~2E~2E~20",
        "~2E~2E~20/guard.bin",
        "name~2E",
        "name~20",
        "~4EUL.txt",
        "~63on",
        "~43OM1.bin",
        "~6CPt9",
        "~2F",
        "~7E2F",
        "a~3F~01~80",
        "Readme",
        "README~i0000000E",
        "a~3F",
        "A~3F~i00000010",
        "same",
        "same~i00000012",
        "mix",
        "mix/inside.bin",
        "MIX~i00000015",
        "~e",
        NULL,
        NULL,
        "~4EUL .txt",
        "file~5Cname",
        "~2E~2E~2E",
        "~50RN",
        "~41UX",
        "~43OM2",
        "~43OM3",
        "~43OM4",
        "~43OM5",
        "~43OM6",
        "~43OM7",
        "~43OM8",
        "~43OM9",
        "~4CPT1",
        "~4CPT2",
        "~4CPT3",
        "~4CPT4",
        "~4CPT5",
        "~4CPT6",
        "~4CPT7",
        "~4CPT8",
        "COM~C2~B9",
        "LPT~C2~B2",
        "d~7F",
        "~3C~3E~3A~22~7C~3F~2A",
        "branch",
        "BRANCH~i00000033",
        "BRANCH~i00000033/leaf.bin",
    };
    if (disc == NULL || gc_disc_entry_count(disc) != PORTABLE_ENTRY_COUNT) {
        return 0;
    }
    for (uint32_t i = 0; i < PORTABLE_ENTRY_COUNT; i++) {
        const GCEntry* entry = gc_disc_entry(disc, (int)i);
        if (entry == NULL) {
            return 0;
        }
        if (i == PORTABLE_FIRST_LONG_INDEX || i == PORTABLE_SECOND_LONG_INDEX) {
            if (!long_component_matches(entry->name, i)) {
                return 0;
            }
        } else if (strcmp(entry->name, expected[i]) != 0) {
            return 0;
        }
        int should_be_directory = i == 0 || i == PORTABLE_PARENT_DIRECTORY_INDEX ||
                                  i == PORTABLE_MIX_DIRECTORY_INDEX || i == 51;
        if ((entry->type == GC_ENTRY_DIR) != should_be_directory) {
            return 0;
        }
    }
    return strcmp(gc_disc_entry(disc, PORTABLE_FIRST_LONG_INDEX)->name,
                  gc_disc_entry(disc, PORTABLE_SECOND_LONG_INDEX)->name) != 0;
}

static int portable_payloads_match(const char* files_root, const GCDisc* disc) {
    char path[768];
    for (uint32_t i = 1; i < PORTABLE_ENTRY_COUNT; i++) {
        const GCEntry* entry = gc_disc_entry(disc, (int)i);
        if (entry->type == GC_ENTRY_DIR) {
            continue;
        }
        if (set_path(path, sizeof(path), files_root, entry->name) != 0) {
            return 0;
        }
        unsigned char expected = (unsigned char)i;
        if (!file_matches(path, &expected, 1)) {
            return 0;
        }
    }
    return 1;
}

int main(void) {
    static const char test_root[] = "siphon-utf8-test";
    static const char root[] = "siphon-utf8-test/\xE8\xB3\x87\xE7\x94\xA2-\xF0\x9F\x9A\x80";
    static const char symbols[] = "example = .text:0x80000000; // size:0x4\n";
    char archive_path[256];
    char disc_path[256];
    char portable_disc_path[256];
    char malformed_disc_path[256];
    char short_fst_disc_path[256];
    char bad_name_offset_disc_path[256];
    char ciso_path[256];
    char disc_extract_path[256];
    char portable_extract_path[256];
    char portable_files_path[320];
    char portable_sentinel_path[320];
    char disc_payload_path[320];
    char disc_empty_path[320];
    char disc_guard_path[320];
    char disc_empty_directory_probe[320];
    char escaped_guard_path[320];
    char single_payload_path[320];
    char single_empty_path[320];
    char copy_path[256];
    char extract_path[256];
    char extracted_file[320];
    char yaz0_input_path[256];
    char yaz0_output_path[256];
    char symbols_path[256];
    if (set_path(archive_path, sizeof(archive_path), root, "minimal.arc") != 0 ||
        set_path(disc_path, sizeof(disc_path), root, "game.iso") != 0 ||
        set_path(portable_disc_path, sizeof(portable_disc_path), root, "portable-names.iso") != 0 ||
        set_path(malformed_disc_path, sizeof(malformed_disc_path), root, "unterminated-name.iso") != 0 ||
        set_path(short_fst_disc_path, sizeof(short_fst_disc_path), root, "short-fst.iso") != 0 ||
        set_path(bad_name_offset_disc_path, sizeof(bad_name_offset_disc_path), root, "bad-name-offset.iso") != 0 ||
        set_path(ciso_path, sizeof(ciso_path), root, "game.ciso") != 0 ||
        set_path(disc_extract_path, sizeof(disc_extract_path), root, "disc") != 0 ||
        set_path(portable_extract_path, sizeof(portable_extract_path), root, "portable-disc") != 0 ||
        set_path(portable_files_path, sizeof(portable_files_path), portable_extract_path, "files") != 0 ||
        set_path(portable_sentinel_path, sizeof(portable_sentinel_path), portable_extract_path, "sentinel.bin") != 0 ||
        set_path(disc_payload_path, sizeof(disc_payload_path), disc_extract_path,
                 "files/nested/payload.bin") != 0 ||
        set_path(disc_empty_path, sizeof(disc_empty_path), disc_extract_path,
                 "files/nested/empty.bin") != 0 ||
        set_path(disc_guard_path, sizeof(disc_guard_path), disc_extract_path,
                  "files/~2E~2E/guard.bin") != 0 ||
        set_path(disc_empty_directory_probe, sizeof(disc_empty_directory_probe), disc_extract_path,
                 "files/vacant/probe.bin") != 0 ||
        set_path(escaped_guard_path, sizeof(escaped_guard_path), disc_extract_path,
                 "guard.bin") != 0 ||
        set_path(single_payload_path, sizeof(single_payload_path), root,
                 "single/nested/payload.bin") != 0 ||
        set_path(single_empty_path, sizeof(single_empty_path), root,
                 "single/nested/empty.bin") != 0 ||
        set_path(copy_path, sizeof(copy_path), root, "copied.bti") != 0 ||
        set_path(extract_path, sizeof(extract_path), root, "extracted") != 0 ||
        set_path(extracted_file, sizeof(extracted_file), extract_path, "tex/sw_rope.bti") != 0 ||
        set_path(yaz0_input_path, sizeof(yaz0_input_path), root, "yaz0-input.bin") != 0 ||
        set_path(yaz0_output_path, sizeof(yaz0_output_path), root, "yaz0-output.bin") != 0 ||
        set_path(symbols_path, sizeof(symbols_path), root, "test.map") != 0) {
        fprintf(stderr, "Could not construct the UTF-8 test paths\n");
        return 1;
    }

    if (confluence_directory_create(test_root) != 0 || confluence_directory_create(root) != 0) {
        fprintf(stderr, "Could not create the Unicode test directory\n");
        return 1;
    }
    if (copy_file("test/fixtures/minimal.arc", archive_path) != 0) {
        fprintf(stderr, "Could not copy the RARC fixture to a Unicode path\n");
        return 2;
    }
    if (write_disc_fixture(disc_path) != 0) {
        fprintf(stderr, "Could not write the disc fixture to a Unicode path\n");
        return 3;
    }
    if (write_portable_name_disc_fixture(portable_disc_path) != 0 ||
        write_unterminated_name_disc_fixture(malformed_disc_path) != 0 ||
        write_short_fst_disc_fixture(short_fst_disc_path) != 0 ||
        write_out_of_range_name_disc_fixture(bad_name_offset_disc_path) != 0) {
        fprintf(stderr, "Could not write the portable-name disc fixtures\n");
        return 4;
    }
    if (copy_file("test/fixtures/mock/gc/game.ciso", ciso_path) != 0) {
        fprintf(stderr, "Could not copy the CISO fixture to a Unicode path\n");
        return 5;
    }
    if (write_file(yaz0_input_path, expected_payload, sizeof(expected_payload)) != 0) {
        fprintf(stderr, "Could not write the Yaz0 input to a Unicode path\n");
        return 6;
    }
    if (write_file(symbols_path, symbols, sizeof(symbols) - 1) != 0) {
        fprintf(stderr, "Could not write the symbol map to a Unicode path\n");
        return 7;
    }

    SiphonDiscInfo info = {0};
    if (siphon_disc_inspect(disc_path, &info, silent_log, NULL) != SIPHON_OK) {
        fprintf(stderr, "siphon_disc_inspect could not open a Unicode path\n");
        return 7;
    }
    if (strcmp(info.game_id, "SIPHON") != 0 || info.entry_count != 7) {
        fprintf(stderr, "siphon_disc_inspect did not return the synthetic disc metadata\n");
        return 8;
    }
    SiphonDiscInfo ciso_info = {0};
    if (siphon_disc_inspect(ciso_path, &ciso_info, silent_log, NULL) != SIPHON_OK ||
        strcmp(ciso_info.format, "CISO") != 0) {
        fprintf(stderr, "siphon_disc_inspect could not read a CISO from a Unicode path\n");
        return 9;
    }
    if (siphon_disc_extract(disc_path, disc_extract_path, NULL, 0, silent_log, NULL) != SIPHON_OK) {
        fprintf(stderr, "siphon_disc_extract could not write below a Unicode path\n");
        return 10;
    }
    if (!file_matches(disc_payload_path, expected_payload, sizeof(expected_payload))) {
        fprintf(stderr, "siphon_disc_extract did not write the nested FST payload\n");
        return 11;
    }
    if (!file_size_is(disc_empty_path, 0)) {
        fprintf(stderr, "siphon_disc_extract did not create the empty FST file\n");
        return 12;
    }
    if (!file_matches(disc_guard_path, expected_payload, sizeof(expected_payload))) {
        fprintf(stderr, "siphon_disc_extract did not encode the parent FST component\n");
        return 13;
    }
    if (file_exists(escaped_guard_path)) {
        fprintf(stderr, "siphon_disc_extract wrote an FST member outside files/\n");
        return 14;
    }
    if (write_file(disc_empty_directory_probe, expected_payload, sizeof(expected_payload)) != 0) {
        fprintf(stderr, "siphon_disc_extract did not create the empty FST directory\n");
        return 15;
    }

    if (confluence_directory_create(portable_extract_path) != 0 ||
        write_file(portable_sentinel_path, expected_payload, sizeof(expected_payload)) != 0) {
        fprintf(stderr, "Could not prepare the portable-name extraction sentinel\n");
        return 16;
    }
    GCDisc* portable_disc = gc_disc_open(portable_disc_path);
    if (!portable_entries_match(portable_disc)) {
        if (portable_disc != NULL) {
            gc_disc_close(portable_disc);
        }
        fprintf(stderr, "gc_disc_open did not produce the portable FST name contract\n");
        return 17;
    }
    if (gc_disc_extract_all(portable_disc, portable_extract_path) != 0 ||
        !portable_payloads_match(portable_files_path, portable_disc) ||
        !file_matches(portable_sentinel_path, expected_payload, sizeof(expected_payload))) {
        gc_disc_close(portable_disc);
        fprintf(stderr, "portable FST extraction lost, collided, or escaped a member\n");
        return 18;
    }
    gc_disc_close(portable_disc);
    const char* invalid_discs[] = { malformed_disc_path, short_fst_disc_path, bad_name_offset_disc_path };
    for (size_t attempt = 0; attempt < 64; attempt++) {
        for (size_t i = 0; i < sizeof(invalid_discs) / sizeof(invalid_discs[0]); i++) {
            GCDisc* invalid_disc = gc_disc_open(invalid_discs[i]);
            if (invalid_disc != NULL) {
                gc_disc_close(invalid_disc);
                fprintf(stderr, "gc_disc_open accepted a malformed FST\n");
                return 19;
            }
        }
    }

    GCDisc* disc = gc_disc_open(disc_path);
    if (disc == NULL || gc_disc_entry_count(disc) != 7 ||
        strcmp(gc_disc_entry(disc, 2)->name, "nested/payload.bin") != 0 ||
        strcmp(gc_disc_entry(disc, 3)->name, "nested/empty.bin") != 0 ||
        strcmp(gc_disc_entry(disc, VACANT_DIRECTORY_INDEX)->name, "vacant") != 0) {
        if (disc != NULL) {
            gc_disc_close(disc);
        }
        fprintf(stderr, "gc_disc_open did not retain the synthetic FST entries\n");
        return 16;
    }
    if (gc_disc_extract_file(disc, 2, single_payload_path) != 0 ||
        gc_disc_extract_file(disc, 3, single_empty_path) != 0) {
        gc_disc_close(disc);
        fprintf(stderr, "gc_disc_extract_file could not create nested UTF-8 output paths\n");
        return 17;
    }
    gc_disc_close(disc);
    if (!file_matches(single_payload_path, expected_payload, sizeof(expected_payload))) {
        fprintf(stderr, "gc_disc_extract_file did not write the requested payload\n");
        return 18;
    }
    if (!file_size_is(single_empty_path, 0)) {
        fprintf(stderr, "gc_disc_extract_file did not create the requested empty file\n");
        return 19;
    }
    if (siphon_arc_list(archive_path, silent_log, NULL) != SIPHON_OK) {
        fprintf(stderr, "siphon_arc_list could not open a Unicode path\n");
        return 20;
    }
    if (siphon_arc_copy(archive_path, "tex/sw_rope.bti", copy_path, silent_log, NULL) != SIPHON_OK ||
        !file_size_is(copy_path, 160)) {
        fprintf(stderr, "siphon_arc_copy did not write the expected file to a Unicode path\n");
        return 21;
    }
    if (siphon_arc_extract(archive_path, extract_path, silent_log, NULL) != SIPHON_OK ||
        !file_size_is(extracted_file, 160)) {
        fprintf(stderr, "siphon_arc_extract did not write the expected file below a Unicode path\n");
        return 22;
    }
    if (siphon_yaz0_decompress_file(yaz0_input_path, yaz0_output_path, silent_log, NULL) != SIPHON_OK ||
        !file_matches(yaz0_output_path, expected_payload, sizeof(expected_payload))) {
        fprintf(stderr, "siphon_yaz0_decompress_file did not write the expected bytes to a Unicode path\n");
        return 23;
    }

    GCSymbolTable symbol_table;
    if (gc_symbols_load(&symbol_table, symbols_path) != 0) {
        fprintf(stderr, "gc_symbols_load could not open a Unicode path\n");
        return 24;
    }
    int found_symbol = gc_symbols_find(&symbol_table, "example") != NULL;
    gc_symbols_free(&symbol_table);
    if (!found_symbol) {
        fprintf(stderr, "gc_symbols_load did not retain the expected symbol\n");
        return 25;
    }
    return 0;
}
