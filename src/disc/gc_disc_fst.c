#include <confluence/file.h>
#include "gc_disc_internal.h"
#include "siphon_log.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int is_path_separator(char value) {
#ifdef _WIN32
    return value == '/' || value == '\\';
#else
    return value == '/';
#endif
}

static size_t path_root_length(const char* path) {
    size_t length = strlen(path);
#ifdef _WIN32
    if (length >= 2 && path[1] == ':') {
        return length >= 3 && is_path_separator(path[2]) ? 3 : 2;
    }
    if (length >= 2 && is_path_separator(path[0]) && is_path_separator(path[1])) {
        size_t position = 2;
        while (position < length && !is_path_separator(path[position])) {
            position++;
        }
        while (position < length && is_path_separator(path[position])) {
            position++;
        }
        while (position < length && !is_path_separator(path[position])) {
            position++;
        }
        return position < length ? position + 1 : length;
    }
#endif
    return length > 0 && is_path_separator(path[0]) ? 1 : 0;
}

static char* path_join(const char* directory, const char* name) {
    if (directory == NULL || name == NULL) {
        errno = EINVAL;
        return NULL;
    }

    size_t directory_length = strlen(directory);
    size_t name_length = strlen(name);
    int add_separator = directory_length > 0 && !is_path_separator(directory[directory_length - 1]);
    if (directory_length > SIZE_MAX - name_length - (size_t)add_separator - 1) {
        errno = ENOMEM;
        return NULL;
    }

    char* result = malloc(directory_length + (size_t)add_separator + name_length + 1);
    if (result == NULL) {
        return NULL;
    }
    memcpy(result, directory, directory_length);
    if (add_separator) {
        result[directory_length++] = '/';
    }
    memcpy(result + directory_length, name, name_length + 1);
    return result;
}

static void log_path_error(const char* action, const char* path) {
    int error = errno;
#ifdef _MSC_VER
    char message[256] = {0};
    if (strerror_s(message, sizeof(message), error) != 0) {
        snprintf(message, sizeof(message), "error %d", error);
    }
    siphon_log("%s '%s': %s", action, path, message);
#else
    siphon_log("%s '%s': %s", action, path, strerror(error));
#endif
}

static int create_directory(const char* path) {
    if (confluence_directory_create(path) == 0 || errno == EEXIST) {
        return 0;
    }
    log_path_error("could not create directory", path);
    return -1;
}

static int create_directories(const char* path) {
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    size_t length = strlen(path);
    char* copy = malloc(length + 1);
    if (copy == NULL) {
        return -1;
    }
    memcpy(copy, path, length + 1);

    size_t root_length = path_root_length(copy);
    while (length > root_length && is_path_separator(copy[length - 1])) {
        copy[--length] = '\0';
    }
    if (length == root_length) {
        free(copy);
        return 0;
    }

    int result = 0;
    for (char* position = copy + root_length; *position != '\0'; position++) {
        if (!is_path_separator(*position) || position == copy || is_path_separator(position[-1])) {
            continue;
        }
        char separator = *position;
        *position = '\0';
        if (create_directory(copy) != 0) {
            result = -1;
            *position = separator;
            break;
        }
        *position = separator;
    }
    if (result == 0) {
        result = create_directory(copy);
    }
    free(copy);
    return result;
}

static int create_parent_directories(const char* path) {
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    size_t length = strlen(path);
    char* parent = malloc(length + 1);
    if (parent == NULL) {
        return -1;
    }
    memcpy(parent, path, length + 1);

    char* separator = strrchr(parent, '/');
#ifdef _WIN32
    char* backslash = strrchr(parent, '\\');
    if (backslash != NULL && (separator == NULL || backslash > separator)) {
        separator = backslash;
    }
#endif
    int result = 0;
    if (separator != NULL) {
        *separator = '\0';
        if (parent[0] != '\0') {
            result = create_directories(parent);
        }
    }
    free(parent);
    return result;
}

enum {
    GC_DISC_COMPONENT_MAX = 255,
    GC_DISC_INDEX_SUFFIX_LENGTH = 10,
};

typedef struct {
    uint32_t parent;
    uint32_t end;
    char* component;
    size_t component_length;
    size_t path_length;
    int is_directory;
} GCFstParsedEntry;

typedef struct {
    uint32_t parent;
    uint32_t index;
    const char* component;
} GCFstCollisionKey;

static unsigned char ascii_fold(unsigned char value) {
    return value >= 'A' && value <= 'Z' ? (unsigned char)(value + ('a' - 'A')) : value;
}

static int ascii_folded_compare(const char* left, const char* right) {
    while (*left != '\0' && *right != '\0') {
        unsigned char folded_left = ascii_fold((unsigned char)*left++);
        unsigned char folded_right = ascii_fold((unsigned char)*right++);
        if (folded_left != folded_right) {
            return folded_left < folded_right ? -1 : 1;
        }
    }
    if (*left == *right) {
        return 0;
    }
    return *left == '\0' ? -1 : 1;
}

static int compare_collision_keys(const void* left, const void* right) {
    const GCFstCollisionKey* a = (const GCFstCollisionKey*)left;
    const GCFstCollisionKey* b = (const GCFstCollisionKey*)right;
    if (a->parent != b->parent) {
        return a->parent < b->parent ? -1 : 1;
    }
    int name_compare = ascii_folded_compare(a->component, b->component);
    if (name_compare != 0) {
        return name_compare;
    }
    if (a->index == b->index) {
        return 0;
    }
    return a->index < b->index ? -1 : 1;
}

static int ascii_stem_equals(const unsigned char* name, size_t length, const char* expected) {
    size_t expected_length = strlen(expected);
    if (length != expected_length) {
        return 0;
    }
    for (size_t i = 0; i < length; i++) {
        if (ascii_fold(name[i]) != ascii_fold((unsigned char)expected[i])) {
            return 0;
        }
    }
    return 1;
}

static int is_windows_device_name(const unsigned char* name, size_t length) {
    size_t stem_length = 0;
    while (stem_length < length && name[stem_length] != '.') {
        stem_length++;
    }
    while (stem_length > 0 && name[stem_length - 1] == ' ') {
        stem_length--;
    }
    if (ascii_stem_equals(name, stem_length, "CON") || ascii_stem_equals(name, stem_length, "PRN") ||
        ascii_stem_equals(name, stem_length, "AUX") || ascii_stem_equals(name, stem_length, "NUL")) {
        return 1;
    }
    if (stem_length == 4 && name[3] >= '1' && name[3] <= '9') {
        return ascii_stem_equals(name, 3, "COM") || ascii_stem_equals(name, 3, "LPT");
    }
    return 0;
}

static int component_byte_requires_escape(unsigned char value, size_t index, size_t trailing_start,
                                          int escape_first) {
    if ((escape_first && index == 0) || index >= trailing_start || value < 0x20 || value >= 0x7F || value == '~') {
        return 1;
    }
    return value == '<' || value == '>' || value == ':' || value == '"' || value == '/' || value == '\\' ||
           value == '|' || value == '?' || value == '*';
}

static size_t component_token_length(const char* component, size_t length, size_t offset) {
    if (component[offset] != '~') {
        return 1;
    }
    return offset + 1 < length && component[offset + 1] == 'e' ? 2 : 3;
}

static int append_index_suffix(char** component, size_t* length, uint32_t index) {
    size_t maximum_prefix = GC_DISC_COMPONENT_MAX - GC_DISC_INDEX_SUFFIX_LENGTH;
    size_t prefix = 0;
    while (prefix < *length) {
        size_t token_length = component_token_length(*component, *length, prefix);
        if (token_length > maximum_prefix - prefix) {
            break;
        }
        prefix += token_length;
    }

    size_t suffixed_length = prefix + GC_DISC_INDEX_SUFFIX_LENGTH;
    char* resized = (char*)realloc(*component, suffixed_length + 1);
    if (resized == NULL) {
        return -1;
    }
    *component = resized;
    snprintf(resized + prefix, GC_DISC_INDEX_SUFFIX_LENGTH + 1, "~i%08X", index);
    *length = suffixed_length;
    return 0;
}

static int encode_fst_component(const unsigned char* raw_name, size_t raw_length, uint32_t index,
                                char** component, size_t* component_length) {
    static const char hex[] = "0123456789ABCDEF";
    if (raw_length == 0) {
        *component = (char*)malloc(3);
        if (*component == NULL) {
            return -1;
        }
        memcpy(*component, "~e", 3);
        *component_length = 2;
        return 0;
    }
    if (raw_length > (SIZE_MAX - 1) / 3) {
        return -1;
    }

    size_t trailing_start = raw_length;
    while (trailing_start > 0 &&
           (raw_name[trailing_start - 1] == ' ' || raw_name[trailing_start - 1] == '.')) {
        trailing_start--;
    }
    int escape_first = is_windows_device_name(raw_name, raw_length);
    size_t encoded_length = 0;
    for (size_t i = 0; i < raw_length; i++) {
        size_t added = component_byte_requires_escape(raw_name[i], i, trailing_start, escape_first) ? 3 : 1;
        if (encoded_length > SIZE_MAX - added) {
            return -1;
        }
        encoded_length += added;
    }

    char* encoded = (char*)malloc(encoded_length + 1);
    if (encoded == NULL) {
        return -1;
    }
    char* output = encoded;
    for (size_t i = 0; i < raw_length; i++) {
        unsigned char value = raw_name[i];
        if (component_byte_requires_escape(value, i, trailing_start, escape_first)) {
            *output++ = '~';
            *output++ = hex[value >> 4];
            *output++ = hex[value & 0x0F];
        } else {
            *output++ = (char)value;
        }
    }
    *output = '\0';
    *component = encoded;
    *component_length = encoded_length;
    if (encoded_length > GC_DISC_COMPONENT_MAX && append_index_suffix(component, component_length, index) != 0) {
        free(encoded);
        *component = NULL;
        return -1;
    }
    return 0;
}

static void free_parsed_fst_entries(GCFstParsedEntry* parsed, uint32_t count) {
    if (parsed == NULL) {
        return;
    }
    for (uint32_t i = 1; i < count; i++) {
        free(parsed[i].component);
    }
    free(parsed);
}

int gc_disc_parse_fst(GCDisc* disc) {
    if (gc_wii_wrap(disc) != 0) {
        siphon_log("FST: gc_wii_wrap failed");
        return -1;
    }
    if (disc->read(disc, 0, disc->boot, 0x440) < 0) {
        siphon_log("FST: boot.bin read failed");
        return -1;
    }

    memcpy(disc->gameId, disc->boot, 6);
    disc->gameId[6] = '\0';

    disc->dolOffset = gc_be32(disc->boot + 0x420) << disc->offsetShift;
    disc->fstOffset = gc_be32(disc->boot + 0x424) << disc->offsetShift;
    disc->fstSize   = gc_be32(disc->boot + 0x428) << disc->offsetShift;

    if (disc->read(disc, 0x440, disc->bi2, 0x2000) < 0) {
        siphon_log("FST: bi2 read failed");
        return -1;
    }

    uint8_t appHdr[0x20];
    if (disc->read(disc, 0x2440, appHdr, 0x20) < 0) {
        siphon_log("FST: apploader header read failed");
        return -1;
    }
    uint32_t appCode    = gc_be32(appHdr + 0x14);
    uint32_t appTrailer = gc_be32(appHdr + 0x18);
    disc->apploaderSize = 0x20 + appCode + appTrailer;
    disc->apploader = (uint8_t*)malloc(disc->apploaderSize);
    if (!disc->apploader) {
        siphon_log("FST: apploader alloc failed (size=%u)", disc->apploaderSize);
        return -1;
    }
    if (disc->read(disc, 0x2440, disc->apploader, disc->apploaderSize) < 0) {
        siphon_log("FST: apploader read failed");
        return -1;
    }

    disc->fstData = (uint8_t*)malloc(disc->fstSize);
    if (!disc->fstData) {
        siphon_log("FST: fst alloc failed (size=0x%X)", disc->fstSize);
        return -1;
    }
    if (disc->read(disc, disc->fstOffset, disc->fstData, disc->fstSize) < 0) {
        siphon_log("FST: fst read failed at 0x%X size=0x%X", disc->fstOffset, disc->fstSize);
        return -1;
    }

    if (disc->fstSize < 12) {
        siphon_log("FST: table is smaller than the root entry");
        return -1;
    }

    disc->entryCount = gc_be32(disc->fstData + 8);
    if (disc->entryCount == 0 || disc->entryCount > 100000) {
        siphon_log("FST: invalid entry count %u", disc->entryCount);
        return -1;
    }

    size_t strOff = (size_t)disc->entryCount * 12;
    if (strOff > disc->fstSize || disc->fstData[0] == 0) {
        siphon_log("FST: invalid entry table bounds or root entry");
        return -1;
    }
    disc->stringTable = (const char*)(disc->fstData + strOff);
    size_t stringTableSize = disc->fstSize - strOff;

    disc->entries = (GCEntry*)calloc(disc->entryCount, sizeof(GCEntry));
    if (!disc->entries) return -1;

    GCFstParsedEntry* parsed = (GCFstParsedEntry*)calloc(disc->entryCount, sizeof(GCFstParsedEntry));
    if (parsed == NULL) return -1;

    uint32_t dirIndexes[256];
    uint32_t dirEnd[256];
    int dirDepth = 1;

    dirIndexes[0] = 0;
    dirEnd[0] = disc->entryCount;

    for (uint32_t i = 1; i < disc->entryCount; i++) {
        const uint8_t* e = disc->fstData + i * 12;
        uint32_t nameOff = ((uint32_t)e[1] << 16) | ((uint32_t)e[2] << 8) | e[3];
        while (dirDepth > 1 && i >= dirEnd[dirDepth - 1]) dirDepth--;

        if (nameOff >= stringTableSize) {
            siphon_log("FST: entry %u name offset is outside the string table", i);
            free_parsed_fst_entries(parsed, disc->entryCount);
            return -1;
        }
        const unsigned char* name = (const unsigned char*)disc->stringTable + nameOff;
        size_t remaining = stringTableSize - nameOff;
        const unsigned char* terminator = (const unsigned char*)memchr(name, '\0', remaining);
        if (terminator == NULL) {
            siphon_log("FST: entry %u name is not terminated inside the string table", i);
            free_parsed_fst_entries(parsed, disc->entryCount);
            return -1;
        }

        parsed[i].parent = dirIndexes[dirDepth - 1];
        parsed[i].is_directory = e[0] != 0;
        if (encode_fst_component(name, (size_t)(terminator - name), i, &parsed[i].component,
                                 &parsed[i].component_length) != 0) {
            siphon_log("FST: could not encode entry %u name", i);
            free_parsed_fst_entries(parsed, disc->entryCount);
            return -1;
        }

        if (parsed[i].is_directory) {
            parsed[i].end = gc_be32(e + 8);
            if (parsed[i].end <= i || parsed[i].end > dirEnd[dirDepth - 1]) {
                siphon_log("FST: directory entry %u has an invalid end index", i);
                free_parsed_fst_entries(parsed, disc->entryCount);
                return -1;
            }
            if (dirDepth >= 256) {
                siphon_log("FST directory nesting exceeds 256; aborting");
                free_parsed_fst_entries(parsed, disc->entryCount);
                return -1;
            }
            dirIndexes[dirDepth] = i;
            dirEnd[dirDepth] = parsed[i].end;
            dirDepth++;
        }
    }

    size_t collisionCount = disc->entryCount - 1;
    GCFstCollisionKey* collisionKeys =
        (GCFstCollisionKey*)malloc((collisionCount > 0 ? collisionCount : 1) * sizeof(GCFstCollisionKey));
    if (collisionKeys == NULL) {
        free_parsed_fst_entries(parsed, disc->entryCount);
        return -1;
    }
    for (uint32_t i = 1; i < disc->entryCount; i++) {
        collisionKeys[i - 1].parent = parsed[i].parent;
        collisionKeys[i - 1].index = i;
        collisionKeys[i - 1].component = parsed[i].component;
    }
    qsort(collisionKeys, collisionCount, sizeof(GCFstCollisionKey), compare_collision_keys);
    for (size_t first = 0; first < collisionCount;) {
        size_t after = first + 1;
        while (after < collisionCount && collisionKeys[after].parent == collisionKeys[first].parent &&
               ascii_folded_compare(collisionKeys[after].component, collisionKeys[first].component) == 0) {
            after++;
        }
        for (size_t duplicate = first + 1; duplicate < after; duplicate++) {
            uint32_t index = collisionKeys[duplicate].index;
            if (append_index_suffix(&parsed[index].component, &parsed[index].component_length, index) != 0) {
                free(collisionKeys);
                free_parsed_fst_entries(parsed, disc->entryCount);
                return -1;
            }
        }
        first = after;
    }
    free(collisionKeys);

    size_t totalPathLen = 0;
    for (uint32_t i = 1; i < disc->entryCount; i++) {
        size_t parent_length = parsed[parsed[i].parent].path_length;
        size_t path_length = parent_length;
        if (path_length > 0) {
            if (path_length == SIZE_MAX) {
                free_parsed_fst_entries(parsed, disc->entryCount);
                return -1;
            }
            path_length++;
        }
        if (parsed[i].component_length > SIZE_MAX - path_length) {
            free_parsed_fst_entries(parsed, disc->entryCount);
            return -1;
        }
        path_length += parsed[i].component_length;
        if (path_length == SIZE_MAX || totalPathLen > SIZE_MAX - path_length - 1) {
            free_parsed_fst_entries(parsed, disc->entryCount);
            return -1;
        }
        parsed[i].path_length = path_length;
        totalPathLen += path_length + 1;
    }

    disc->pathBuf = (char*)malloc(totalPathLen > 0 ? totalPathLen : 1);
    if (!disc->pathBuf) {
        free_parsed_fst_entries(parsed, disc->entryCount);
        return -1;
    }

    char* pathWrite = disc->pathBuf;

    disc->entries[0].type = GC_ENTRY_DIR;
    disc->entries[0].name = "";
    disc->entries[0].discOffset = 0;
    disc->entries[0].size = disc->entryCount;

    for (uint32_t i = 1; i < disc->entryCount; i++) {
        const uint8_t* e = disc->fstData + i * 12;
        char* pathStart = pathWrite;
        size_t parent_length = parsed[parsed[i].parent].path_length;
        if (parent_length > 0) {
            memcpy(pathWrite, disc->entries[parsed[i].parent].name, parent_length);
            pathWrite += parent_length;
            *pathWrite++ = '/';
        }
        memcpy(pathWrite, parsed[i].component, parsed[i].component_length);
        pathWrite += parsed[i].component_length;
        *pathWrite++ = '\0';

        disc->entries[i].name = pathStart;
        disc->entries[i].discOffset = gc_be32(e + 4) << disc->offsetShift;
        disc->entries[i].size = gc_be32(e + 8);

        if (parsed[i].is_directory) {
            disc->entries[i].type = GC_ENTRY_DIR;
        } else {
            disc->entries[i].type = GC_ENTRY_FILE;
        }
    }

    free_parsed_fst_entries(parsed, disc->entryCount);
    return 0;
}

void gc_disc_free_parsed(GCDisc* disc) {
    if (!disc) return;
    free(disc->apploader);  disc->apploader = NULL;
    free(disc->fstData);    disc->fstData = NULL;
    free(disc->entries);    disc->entries = NULL;
    free(disc->pathBuf);    disc->pathBuf = NULL;
}

static int write_buf(const char* path, const void* data, size_t size) {
    FILE* f = confluence_file_open(path, "wb");
    if (!f) {
        log_path_error("could not open output file", path);
        return -1;
    }
    int result = fwrite(data, 1, size, f) == size ? 0 : -1;
    if (fclose(f) != 0) {
        result = -1;
    }
    return result;
}

static size_t calc_dol_size(const uint8_t* hdr) {
    size_t max = 0x100;
    for (int i = 0; i < 18; i++) {
        uint32_t off = gc_be32(hdr + i * 4);
        uint32_t sz  = gc_be32(hdr + 0x90 + i * 4);
        if (off && sz) {
            size_t end = (size_t)off + sz;
            if (end > max) max = end;
        }
    }
    return max;
}

int gc_disc_extract_file(GCDisc* disc, int index, const char* outputPath) {
    if (!disc || !outputPath || outputPath[0] == '\0' ||
        index < 0 || (uint32_t)index >= disc->entryCount) return -1;
    const GCEntry* e = &disc->entries[index];
    if (e->type != GC_ENTRY_FILE) return -1;

    if (create_parent_directories(outputPath) != 0) return -1;

    static const size_t BUF_SIZE = 1 * 1024 * 1024;
    uint8_t* buf = (uint8_t*)malloc(BUF_SIZE);
    if (!buf) return -1;

    int ret = 0;

    if (e->size <= BUF_SIZE) {
        if ((e->size > 0 && disc->read(disc, e->discOffset, buf, e->size) < 0) ||
            write_buf(outputPath, buf, e->size) < 0) {
            ret = -1;
        }
    } else {
        FILE* out = confluence_file_open(outputPath, "wb");
        if (!out) { free(buf); return -1; }
        size_t remaining = e->size;
        uint32_t off = e->discOffset;
        while (remaining > 0) {
            size_t chunk = remaining < BUF_SIZE ? remaining : BUF_SIZE;
            if (disc->read(disc, off, buf, chunk) < 0 ||
                fwrite(buf, 1, chunk, out) != chunk) {
                ret = -1;
                break;
            }
            off += (uint32_t)chunk;
            remaining -= chunk;
        }
        if (fclose(out) != 0) {
            ret = -1;
        }
    }

    free(buf);
    return ret;
}

static int cmp_by_offset(const void* a, const void* b) {
    uint32_t oa = ((const GCEntry*)a)->discOffset;
    uint32_t ob = ((const GCEntry*)b)->discOffset;
    if (oa < ob) return -1;
    if (oa > ob) return 1;
    return 0;
}

int gc_disc_extract_all(GCDisc* disc, const char* outputDir) {
    if (!disc || !outputDir || outputDir[0] == '\0') return -1;

    char* sysDir = path_join(outputDir, "sys");
    char* filesDir = path_join(outputDir, "files");
    if (sysDir == NULL || filesDir == NULL ||
        create_directories(sysDir) != 0 || create_directories(filesDir) != 0) {
        free(filesDir);
        free(sysDir);
        return -1;
    }

    const struct {
        const char* name;
        const void* data;
        size_t size;
    } systemFiles[] = {
        {"boot.bin", disc->boot, 0x440},
        {"bi2.bin", disc->bi2, 0x2000},
        {"apploader.img", disc->apploader, disc->apploaderSize},
        {"fst.bin", disc->fstData, disc->fstSize},
    };
    for (size_t i = 0; i < sizeof(systemFiles) / sizeof(systemFiles[0]); i++) {
        char* path = path_join(sysDir, systemFiles[i].name);
        if (path == NULL || write_buf(path, systemFiles[i].data, systemFiles[i].size) != 0) {
            free(path);
            free(filesDir);
            free(sysDir);
            return -1;
        }
        free(path);
    }

    for (uint32_t i = 1; i < disc->entryCount; i++) {
        if (disc->entries[i].type != GC_ENTRY_DIR) {
            continue;
        }
        char* path = path_join(filesDir, disc->entries[i].name);
        if (path == NULL || create_directories(path) != 0) {
            free(path);
            free(filesDir);
            free(sysDir);
            return -1;
        }
        free(path);
    }

    uint8_t dolHdr[0x100];
    if (disc->read(disc, disc->dolOffset, dolHdr, 0x100) < 0) {
        free(filesDir);
        free(sysDir);
        return -1;
    }
    size_t dolSize = calc_dol_size(dolHdr);

    static const size_t BUF_SIZE = 1 * 1024 * 1024;
    uint8_t* buf = (uint8_t*)malloc(BUF_SIZE);
    if (!buf) {
        free(filesDir);
        free(sysDir);
        return -1;
    }

    char* path = path_join(sysDir, "main.dol");
    if (path == NULL) {
        free(buf);
        free(filesDir);
        free(sysDir);
        return -1;
    }
    {
        FILE* out = confluence_file_open(path, "wb");
        if (!out) {
            free(path);
            free(buf);
            free(filesDir);
            free(sysDir);
            return -1;
        }
        size_t remaining = dolSize;
        uint32_t off = disc->dolOffset;
        while (remaining > 0) {
            size_t chunk = remaining < BUF_SIZE ? remaining : BUF_SIZE;
            if (disc->read(disc, off, buf, chunk) < 0 ||
                fwrite(buf, 1, chunk, out) != chunk) {
                fclose(out);
                free(path);
                free(buf);
                free(filesDir);
                free(sysDir);
                return -1;
            }
            off += (uint32_t)chunk;
            remaining -= chunk;
        }
        if (fclose(out) != 0) {
            free(path);
            free(buf);
            free(filesDir);
            free(sysDir);
            return -1;
        }
    }
    free(path);

    int fileCount = 0;
    for (uint32_t i = 1; i < disc->entryCount; i++) {
        if (disc->entries[i].type == GC_ENTRY_FILE) fileCount++;
    }

    GCEntry* sorted = (GCEntry*)malloc((fileCount > 0 ? fileCount : 1) * sizeof(GCEntry));
    if (!sorted) {
        free(buf);
        free(filesDir);
        free(sysDir);
        return -1;
    }

    int si = 0;
    for (uint32_t i = 1; i < disc->entryCount; i++) {
        if (disc->entries[i].type == GC_ENTRY_FILE)
        sorted[si++] = disc->entries[i];
    }

    qsort(sorted, fileCount, sizeof(GCEntry), cmp_by_offset);

    uint64_t bytesDone = 0;

    int ret = 0;
    for (int i = 0; i < fileCount; i++) {
        const GCEntry* e = &sorted[i];
        path = path_join(filesDir, e->name);
        if (path == NULL) {
            ret = -1;
            break;
        }

        if (e->size <= BUF_SIZE) {
            if ((e->size > 0 && disc->read(disc, e->discOffset, buf, e->size) < 0) ||
                write_buf(path, buf, e->size) < 0) {
                siphon_log("extract failed at %s (off=0x%X sz=%u)",
                        e->name, e->discOffset, e->size);
                ret = -1;
                free(path);
                break;
            }
        } else {
            FILE* out = confluence_file_open(path, "wb");
            if (!out) {
                log_path_error("could not open output file", path);
                free(path);
                ret = -1;
                break;
            }
            size_t remaining = e->size;
            uint32_t off = e->discOffset;
            while (remaining > 0) {
                size_t chunk = remaining < BUF_SIZE ? remaining : BUF_SIZE;
                if (disc->read(disc, off, buf, chunk) < 0 ||
                    fwrite(buf, 1, chunk, out) != chunk) {
                    siphon_log("read/write failed: %s", e->name);
                    fclose(out);
                    free(path);
                    ret = -1;
                    goto done;
                }
                off += (uint32_t)chunk;
                remaining -= chunk;
            }
            if (fclose(out) != 0) {
                free(path);
                ret = -1;
                break;
            }
        }
        free(path);
        bytesDone += e->size;
        if ((i + 1) % 100 == 0 || i + 1 == fileCount) {
            siphon_log("extract progress: %d/%d (%.1f MB written)",
                       i + 1, fileCount, (double)bytesDone / (1024.0 * 1024.0));
        }
    }
done:

    if (ret == 0) {
        siphon_log("extract done: %d files, %.1f MB", fileCount,
                   (double)bytesDone / (1024.0 * 1024.0));
    }

    free(sorted);
    free(buf);
    free(filesDir);
    free(sysDir);
    return ret;
}
