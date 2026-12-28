#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <zlib.h>

static uint8_t dict_zero[32768];
static uint8_t dict_aa[32768];

static int inflate_full(
    const uint8_t *data, size_t data_len,
    size_t byte_pos, int bit_pos,
    const uint8_t *dict,
    uint8_t **out_buf, size_t *out_len,
    size_t *end_byte_pos
) {
    z_stream z;
    memset(&z, 0, sizeof(z));
    if (inflateInit2(&z, -15) != Z_OK) return -1;
    if (inflateSetDictionary(&z, dict, 32768) != Z_OK) {
        inflateEnd(&z);
        return -2;
    }
    if (bit_pos > 0) {
        int rem = 8 - bit_pos;
        if (inflatePrime(&z, rem, data[byte_pos] >> bit_pos) != Z_OK) {
            inflateEnd(&z);
            return -3;
        }
        z.next_in = (Bytef *)(data + byte_pos + 1);
        z.avail_in = (uInt)(data_len - (byte_pos + 1));
    } else {
        z.next_in = (Bytef *)(data + byte_pos);
        z.avail_in = (uInt)(data_len - byte_pos);
    }

    size_t cap = 4 * 1024 * 1024;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) {
        inflateEnd(&z);
        return -4;
    }
    size_t len = 0;

    int ret;
    for (;;) {
        if (len == cap) {
            cap *= 2;
            uint8_t *nbuf = (uint8_t *)realloc(buf, cap);
            if (!nbuf) {
                free(buf);
                inflateEnd(&z);
                return -5;
            }
            buf = nbuf;
        }
        z.next_out = buf + len;
        z.avail_out = (uInt)(cap - len > 0x40000000u ? 0x40000000u : cap - len);
        ret = inflate(&z, Z_NO_FLUSH);
        len = (size_t)(z.next_out - buf);
        if (ret == Z_STREAM_END) {
            *end_byte_pos = (size_t)(z.next_in - data);
            *out_buf = buf;
            *out_len = len;
            inflateEnd(&z);
            return Z_STREAM_END;
        }
        if (ret != Z_OK && ret != Z_BUF_ERROR) {
            free(buf);
            inflateEnd(&z);
            return ret;
        }
        if (ret == Z_BUF_ERROR && z.avail_in == 0 && z.avail_out > 0) {
            free(buf);
            inflateEnd(&z);
            return Z_BUF_ERROR;
        }
    }
}

static int probe_candidate(
    z_stream *z,
    const uint8_t *data, size_t data_len,
    size_t byte_pos, int bit_pos,
    uint8_t *probe_out, size_t probe_out_size,
    int use_dict,
    int *need_dict_retry,
    size_t *end_pos_out,
    size_t *out_bytes_out
) {
    *need_dict_retry = 0;
    inflateReset(z);
    if (use_dict) {
        inflateSetDictionary(z, dict_zero, 32768);
    }
    if (bit_pos > 0) {
        int rem = 8 - bit_pos;
        inflatePrime(z, rem, data[byte_pos] >> bit_pos);
        z->next_in = (Bytef *)(data + byte_pos + 1);
        z->avail_in = (uInt)(data_len - (byte_pos + 1));
    } else {
        z->next_in = (Bytef *)(data + byte_pos);
        z->avail_in = (uInt)(data_len - byte_pos);
    }

    z->next_out = probe_out;
    z->avail_out = (uInt)probe_out_size;

    int ret = inflate(z, Z_NO_FLUSH);
    if (ret == Z_DATA_ERROR) {
        if (!use_dict && z->msg && strstr(z->msg, "too far back") != NULL) {
            *need_dict_retry = 1;
        }
        return 0;
    }
    if (ret != Z_OK && ret != Z_STREAM_END) {
        return 0;
    }

    size_t total_out = probe_out_size - z->avail_out;
    while (ret == Z_OK) {
        z->next_out = probe_out;
        z->avail_out = (uInt)probe_out_size;
        ret = inflate(z, Z_NO_FLUSH);
        total_out += probe_out_size - z->avail_out;
        if (ret == Z_DATA_ERROR && !use_dict && z->msg && strstr(z->msg, "too far back") != NULL) {
            *need_dict_retry = 1;
            return 0;
        }
    }

    if (ret == Z_STREAM_END) {
        size_t end_pos = (size_t)(z->next_in - data);
        *end_pos_out = end_pos;
        *out_bytes_out = total_out;
        if (end_pos >= data_len - 1 && end_pos <= data_len) {
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <input.bin> <stream_len> [output_tail.bin] [--mask <mask.bin>] [--all] [--always-dict] [--start <byte>]\n", argv[0]);
        return 1;
    }
    const char *in_path = argv[1];
    size_t target_len = (size_t)strtoull(argv[2], NULL, 0);
    const char *out_path = NULL;
    const char *mask_path = NULL;
    int find_all = 0;
    int always_dict = 0;
    size_t start_byte = 0;

    for (int i = 3; i < argc; i++) {
        if (strcmp(argv[i], "--all") == 0) {
            find_all = 1;
        } else if (strcmp(argv[i], "--always-dict") == 0) {
            always_dict = 1;
        } else if (strcmp(argv[i], "--start") == 0 && i + 1 < argc) {
            start_byte = (size_t)strtoull(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--mask") == 0 && i + 1 < argc) {
            mask_path = argv[++i];
        } else if (!out_path) {
            out_path = argv[i];
        }
    }

    FILE *fp = fopen(in_path, "rb");
    if (!fp) {
        perror("fopen input");
        return 1;
    }
    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (target_len == 0 || target_len > (size_t)fsize) {
        target_len = (size_t)fsize;
    }
    uint8_t *data = (uint8_t *)malloc(target_len + 16);
    if (!data) {
        fprintf(stderr, "OOM\n");
        fclose(fp);
        return 1;
    }
    memset(data + target_len, 0, 16);
    if (fread(data, 1, target_len, fp) != target_len) {
        perror("fread");
        free(data);
        fclose(fp);
        return 1;
    }
    fclose(fp);

    memset(dict_zero, 0x00, sizeof(dict_zero));
    memset(dict_aa, 0xAA, sizeof(dict_aa));

    z_stream z_nodict, z_dict;
    memset(&z_nodict, 0, sizeof(z_nodict));
    memset(&z_dict, 0, sizeof(z_dict));
    if (inflateInit2(&z_nodict, -15) != Z_OK || inflateInit2(&z_dict, -15) != Z_OK) {
        fprintf(stderr, "inflateInit2 failed\n");
        return 1;
    }
    inflateSetDictionary(&z_dict, dict_zero, 32768);

    uint8_t probe_out[4096];
    uint64_t tested = 0, prefiltered = 0, dict_retries = 0;
    int found = 0;
    size_t best_byte = 0;
    int best_bit = 0;

    fprintf(stderr, "Scanning %s [0x%zx .. 0x%zx) (%zu bytes, always_dict=%d)...\n",
            in_path, start_byte, target_len, target_len - start_byte, always_dict);

    for (size_t byte_pos = start_byte; byte_pos < target_len; byte_pos++) {
        uint32_t w0 = (uint32_t)data[byte_pos]
                    | ((uint32_t)data[byte_pos + 1] << 8)
                    | ((uint32_t)data[byte_pos + 2] << 16)
                    | ((uint32_t)data[byte_pos + 3] << 24);

        for (int bit_pos = 0; bit_pos < 8; bit_pos++) {
            uint32_t w = w0 >> bit_pos;
            uint32_t bfinal = w & 1u;
            uint32_t btype = (w >> 1) & 3u;

            if (btype == 3u) {
                prefiltered++;
                continue;
            }
            if (btype == 0u) {
                size_t p = byte_pos + ((size_t)(bit_pos + 3 + 7) >> 3);
                if (p + 4 > target_len) {
                    prefiltered++;
                    continue;
                }
                uint16_t len = (uint16_t)data[p] | ((uint16_t)data[p + 1] << 8);
                uint16_t nlen = (uint16_t)data[p + 2] | ((uint16_t)data[p + 3] << 8);
                if ((uint16_t)(len ^ nlen) != 0xFFFFu || p + 4 + len > target_len) {
                    prefiltered++;
                    continue;
                }
            } else if (btype == 2u) {
                uint32_t hlit = (w >> 3) & 31u;
                uint32_t hdist = (w >> 8) & 31u;
                if (hlit > 29u || hdist > 29u) {
                    prefiltered++;
                    continue;
                }
            }
            if (bfinal == 1u && byte_pos + 262144 < target_len) {
                prefiltered++;
                continue;
            }

            tested++;
            int need_dict = 0;
            size_t end_pos = 0, out_bytes = 0;
            int ok = 0;
            if (always_dict) {
                ok = probe_candidate(&z_dict, data, target_len, byte_pos, bit_pos,
                                     probe_out, sizeof(probe_out), 1, &need_dict, &end_pos, &out_bytes);
            } else {
                ok = probe_candidate(&z_nodict, data, target_len, byte_pos, bit_pos,
                                     probe_out, sizeof(probe_out), 0, &need_dict, &end_pos, &out_bytes);
                if (!ok && need_dict) {
                    dict_retries++;
                    int dummy = 0;
                    ok = probe_candidate(&z_dict, data, target_len, byte_pos, bit_pos,
                                         probe_out, sizeof(probe_out), 1, &dummy, &end_pos, &out_bytes);
                }
            }

            if (ok) {
                printf("MATCH: byte_pos=0x%zx (%zu) bit_pos=%d bfinal=%u btype=%u end_byte=0x%zx (%zu) delta=%zd out_len=%zu (0x%zx)\n",
                       byte_pos, byte_pos, bit_pos, bfinal, btype,
                       end_pos, end_pos, (ssize_t)target_len - (ssize_t)end_pos,
                       out_bytes, out_bytes);
                fflush(stdout);
                if (!found) {
                    found = 1;
                    best_byte = byte_pos;
                    best_bit = bit_pos;
                }
                if (!find_all) {
                    goto done;
                }
            }
        }
    }

done:
    fprintf(stderr, "Scan finished: found=%d tested=%llu prefiltered=%llu dict_retries=%llu\n",
            found, (unsigned long long)tested, (unsigned long long)prefiltered, (unsigned long long)dict_retries);

    if (found) {
        uint8_t *out0 = NULL, *outA = NULL;
        size_t len0 = 0, lenA = 0, end0 = 0, endA = 0;
        int r0 = inflate_full(data, target_len, best_byte, best_bit, dict_zero, &out0, &len0, &end0);
        int rA = inflate_full(data, target_len, best_byte, best_bit, dict_aa, &outA, &lenA, &endA);
        if (r0 != Z_STREAM_END || rA != Z_STREAM_END || len0 != lenA) {
            fprintf(stderr, "ERROR: dual-dict verification failed: r0=%d rA=%d len0=%zu lenA=%zu\n", r0, rA, len0, lenA);
            return 2;
        }
        uint8_t *mask = (uint8_t *)malloc(len0);
        size_t diff_count = 0;
        size_t diff_first_32k = 0;
        size_t diff_after_32k = 0;
        size_t diff_after_64k = 0;
        size_t first_diff = (size_t)-1;
        size_t last_diff = (size_t)-1;
        for (size_t i = 0; i < len0; i++) {
            if (out0[i] != outA[i]) {
                mask[i] = 0;
                diff_count++;
                if (i < 32768) diff_first_32k++;
                else diff_after_32k++;
                if (i >= 65536) diff_after_64k++;
                if (first_diff == (size_t)-1) first_diff = i;
                last_diff = i;
            } else {
                mask[i] = 1;
            }
        }
        size_t first_clean = (last_diff == (size_t)-1) ? 0 : (last_diff + 1);
        printf("DUAL_DICT_CHECK: len=%zu (0x%zx) end_byte=0x%zx diff_bytes=%zu (first_32k=%zu, after_32k=%zu, after_64k=%zu) first_diff=%zd last_diff=%zd first_100pct_clean_offset=%zu (0x%zx)\n",
               len0, len0, end0, diff_count, diff_first_32k, diff_after_32k, diff_after_64k,
               (first_diff == (size_t)-1 ? (ssize_t)-1 : (ssize_t)first_diff),
               (last_diff == (size_t)-1 ? (ssize_t)-1 : (ssize_t)last_diff),
               first_clean, first_clean);

        if (out_path) {
            FILE *ofp = fopen(out_path, "wb");
            if (!ofp) { perror("fopen output"); return 3; }
            if (fwrite(out0, 1, len0, ofp) != len0) { perror("fwrite"); fclose(ofp); return 3; }
            fclose(ofp);
            printf("SAVED: %s (%zu bytes)\n", out_path, len0);
        }
        if (mask_path) {
            FILE *mfp = fopen(mask_path, "wb");
            if (!mfp) { perror("fopen mask"); return 4; }
            if (fwrite(mask, 1, len0, mfp) != len0) { perror("fwrite mask"); fclose(mfp); return 4; }
            fclose(mfp);
            printf("SAVED_MASK: %s (%zu bytes, 1=exact, 0=contaminated)\n", mask_path, len0);
        }
        free(mask);
        free(out0);
        free(outA);
    }

    inflateEnd(&z_nodict);
    inflateEnd(&z_dict);
    free(data);
    return found ? 0 : 1;
}