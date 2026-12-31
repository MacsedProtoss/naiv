/*
 * Direct-to-OverlayBD libext2fs I/O manager and incremental FS mutator.
 *
 * Implements `struct_io_manager` directly over Rust `BlockBackend` callbacks
 * (`OverlayBdBackend::open_oci` RW upper + lazy RO lowers), requiring zero raw
 * disk files, zero root privileges, and zero kernel/FUSE mounts.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <et/com_err.h>
#include <ext2fs/ext2_fs.h>
#include <ext2fs/ext2_io.h>
#include <ext2fs/ext2fs.h>

struct obd_ext2fs_io_ops {
    int (*read)(void *ctx, void *buf, size_t n, uint64_t off);
    int (*write)(void *ctx, const void *buf, size_t n, uint64_t off);
    int (*flush)(void *ctx);
    int (*discard)(void *ctx, uint64_t off, uint64_t n);
    uint64_t size_bytes;
    void *ctx;
};

struct obd_chan_priv {
    struct obd_ext2fs_io_ops ops;
};

static _Thread_local const struct obd_ext2fs_io_ops *g_open_ops = NULL;

static errcode_t obd_read_exact(const struct obd_ext2fs_io_ops *ops,
                                uint64_t off, void *buf, size_t n) {
    if (n == 0)
        return 0;
    if (off + n > ops->size_bytes)
        return EIO;
    if ((off & 511ULL) == 0 && (n & 511U) == 0) {
        return ops->read(ops->ctx, buf, n, off) == 0 ? 0 : EIO;
    }
    uint64_t aligned_off = off & ~511ULL;
    uint64_t aligned_end = (off + n + 511ULL) & ~511ULL;
    if (aligned_end > ops->size_bytes)
        return EIO;
    size_t aligned_len = (size_t)(aligned_end - aligned_off);
    uint8_t *tmp = malloc(aligned_len);
    if (!tmp)
        return ENOMEM;
    int rc = ops->read(ops->ctx, tmp, aligned_len, aligned_off);
    if (rc == 0)
        memcpy(buf, tmp + (size_t)(off - aligned_off), n);
    free(tmp);
    return rc == 0 ? 0 : EIO;
}

static errcode_t obd_write_exact(const struct obd_ext2fs_io_ops *ops,
                                 uint64_t off, const void *buf, size_t n) {
    if (n == 0)
        return 0;
    if (off + n > ops->size_bytes)
        return EIO;
    if ((off & 511ULL) == 0 && (n & 511U) == 0) {
        return ops->write(ops->ctx, buf, n, off) == 0 ? 0 : EIO;
    }
    uint64_t aligned_off = off & ~511ULL;
    uint64_t aligned_end = (off + n + 511ULL) & ~511ULL;
    if (aligned_end > ops->size_bytes)
        return EIO;
    size_t aligned_len = (size_t)(aligned_end - aligned_off);
    uint8_t *tmp = malloc(aligned_len);
    if (!tmp)
        return ENOMEM;
    int rc = ops->read(ops->ctx, tmp, aligned_len, aligned_off);
    if (rc == 0) {
        memcpy(tmp + (size_t)(off - aligned_off), buf, n);
        rc = ops->write(ops->ctx, tmp, aligned_len, aligned_off);
    }
    free(tmp);
    return rc == 0 ? 0 : EIO;
}

static struct struct_io_manager s_obd_io_manager;

static errcode_t obd_io_open(const char *name, int flags, io_channel *channel) {
    (void)flags;
    if (!g_open_ops || !channel)
        return EXT2_ET_BAD_DEVICE_NAME;
    io_channel io = calloc(1, sizeof(struct struct_io_channel));
    if (!io)
        return ENOMEM;
    struct obd_chan_priv *priv = calloc(1, sizeof(*priv));
    if (!priv) {
        free(io);
        return ENOMEM;
    }
    priv->ops = *g_open_ops;
    io->magic = EXT2_ET_MAGIC_IO_CHANNEL;
    io->manager = &s_obd_io_manager;
    io->name = strdup(name ? name : "obd");
    io->block_size = 1024;
    io->refcount = 1;
    io->flags = CHANNEL_FLAGS_DISCARD_ZEROES;
    io->private_data = priv;
    *channel = io;
    return 0;
}

static errcode_t obd_io_close(io_channel channel) {
    if (!channel)
        return 0;
    if (--channel->refcount > 0)
        return 0;
    struct obd_chan_priv *priv = (struct obd_chan_priv *)channel->private_data;
    if (priv && priv->ops.flush)
        (void)priv->ops.flush(priv->ops.ctx);
    free(priv);
    free(channel->name);
    free(channel);
    return 0;
}

static errcode_t obd_io_set_blksize(io_channel channel, int blksize) {
    if (!channel || blksize <= 0)
        return EINVAL;
    channel->block_size = blksize;
    return 0;
}

static errcode_t obd_io_read_blk64(io_channel channel, unsigned long long block,
                                   int count, void *buf) {
    struct obd_chan_priv *priv = (struct obd_chan_priv *)channel->private_data;
    size_t size = (count < 0) ? (size_t)(-count)
                              : (size_t)count * (size_t)channel->block_size;
    uint64_t off = (uint64_t)block * (uint64_t)channel->block_size;
    return obd_read_exact(&priv->ops, off, buf, size);
}

static errcode_t obd_io_write_blk64(io_channel channel, unsigned long long block,
                                    int count, const void *buf) {
    struct obd_chan_priv *priv = (struct obd_chan_priv *)channel->private_data;
    size_t size = (count < 0) ? (size_t)(-count)
                              : (size_t)count * (size_t)channel->block_size;
    uint64_t off = (uint64_t)block * (uint64_t)channel->block_size;
    return obd_write_exact(&priv->ops, off, buf, size);
}

static errcode_t obd_io_read_blk(io_channel channel, unsigned long block,
                                 int count, void *buf) {
    return obd_io_read_blk64(channel, (unsigned long long)block, count, buf);
}

static errcode_t obd_io_write_blk(io_channel channel, unsigned long block,
                                  int count, const void *buf) {
    return obd_io_write_blk64(channel, (unsigned long long)block, count, buf);
}

static errcode_t obd_io_write_byte(io_channel channel, unsigned long offset,
                                   int count, const void *buf) {
    struct obd_chan_priv *priv = (struct obd_chan_priv *)channel->private_data;
    if (count < 0)
        return EINVAL;
    return obd_write_exact(&priv->ops, (uint64_t)offset, buf, (size_t)count);
}

static errcode_t obd_io_flush(io_channel channel) {
    struct obd_chan_priv *priv = (struct obd_chan_priv *)channel->private_data;
    if (priv->ops.flush)
        return priv->ops.flush(priv->ops.ctx) == 0 ? 0 : EIO;
    return 0;
}

static errcode_t obd_io_discard(io_channel channel, unsigned long long block,
                                unsigned long long count) {
    struct obd_chan_priv *priv = (struct obd_chan_priv *)channel->private_data;
    if (!priv->ops.discard || count == 0)
        return 0;
    uint64_t off = (uint64_t)block * (uint64_t)channel->block_size;
    uint64_t len = (uint64_t)count * (uint64_t)channel->block_size;
    return priv->ops.discard(priv->ops.ctx, off, len) == 0 ? 0 : EIO;
}

static errcode_t obd_io_zeroout(io_channel channel, unsigned long long block,
                                unsigned long long count) {
    return obd_io_discard(channel, block, count);
}

static struct struct_io_manager s_obd_io_manager = {
    .magic = EXT2_ET_MAGIC_IO_MANAGER,
    .name = "OverlayBD I/O Manager",
    .open = obd_io_open,
    .close = obd_io_close,
    .set_blksize = obd_io_set_blksize,
    .read_blk = obd_io_read_blk,
    .write_blk = obd_io_write_blk,
    .flush = obd_io_flush,
    .write_byte = obd_io_write_byte,
    .read_blk64 = obd_io_read_blk64,
    .write_blk64 = obd_io_write_blk64,
    .discard = obd_io_discard,
    .zeroout = obd_io_zeroout,
};

struct obd_ext4_handle {
    ext2_filsys fs;
    int writable;
};

static errcode_t link_with_expand(ext2_filsys fs, ext2_ino_t dir,
                                  const char *name, ext2_ino_t ino, int flags) {
    errcode_t err = ext2fs_link(fs, dir, name, ino, flags);
    if (err == EXT2_ET_DIR_NO_SPACE) {
        err = ext2fs_expand_dir(fs, dir);
        if (err)
            return err;
        err = ext2fs_link(fs, dir, name, ino, flags);
    }
    return err;
}

static errcode_t ensure_dir_chain(ext2_filsys fs, const char *abs_path,
                                  int include_leaf, uint16_t leaf_mode,
                                  uint64_t mtime_sec, ext2_ino_t *out_ino) {
    ext2_ino_t cur = EXT2_ROOT_INO;
    char buf[4096];
    if (snprintf(buf, sizeof(buf), "%s", abs_path) >= (int)sizeof(buf))
        return ENAMETOOLONG;

    char *p = buf;
    while (*p == '/')
        p++;

    while (*p) {
        char *slash = strchr(p, '/');
        int is_last = (slash == NULL);
        if (!include_leaf && is_last)
            break;
        if (slash)
            *slash = '\0';
        if (*p != '\0') {
            ext2_ino_t child = 0;
            errcode_t err = ext2fs_lookup(fs, cur, p, (int)strlen(p), NULL, &child);
            if (err == EXT2_ET_FILE_NOT_FOUND) {
                err = ext2fs_mkdir(fs, cur, 0, p);
                if (err == EXT2_ET_DIR_NO_SPACE) {
                    err = ext2fs_expand_dir(fs, cur);
                    if (!err)
                        err = ext2fs_mkdir(fs, cur, 0, p);
                }
                if (err)
                    return err;
                err = ext2fs_lookup(fs, cur, p, (int)strlen(p), NULL, &child);
                if (err)
                    return err;
                struct ext2_inode din;
                if (ext2fs_read_inode(fs, child, &din) == 0) {
                    uint16_t m = is_last ? (leaf_mode & 0777) : 0755;
                    din.i_mode = LINUX_S_IFDIR | m;
                    din.i_uid = 0;
                    din.i_gid = 0;
                    din.i_mtime = (uint32_t)mtime_sec;
                    din.i_ctime = (uint32_t)mtime_sec;
                    din.i_atime = (uint32_t)mtime_sec;
                    (void)ext2fs_write_inode(fs, child, &din);
                }
            } else if (err) {
                return err;
            }
            cur = child;
        }
        if (!slash)
            break;
        p = slash + 1;
        while (*p == '/')
            p++;
    }
    if (out_ino)
        *out_ino = cur;
    return 0;
}

static const char *path_basename(const char *abs_path) {
    const char *s = strrchr(abs_path, '/');
    return s ? s + 1 : abs_path;
}

int obd_ext4_open(const struct obd_ext2fs_io_ops *ops, int writable,
                  struct obd_ext4_handle **out) {
    if (!ops || !out)
        return EINVAL;
    g_open_ops = ops;
    int flags = EXT2_FLAG_64BITS | (writable ? EXT2_FLAG_RW : 0);
    ext2_filsys fs = NULL;
    errcode_t err = ext2fs_open2("obd", NULL, flags, 0, 0, &s_obd_io_manager, &fs);
    g_open_ops = NULL;
    if (err)
        return (int)err;
    fs->io->manager = &s_obd_io_manager;
    if (writable) {
        err = ext2fs_read_bitmaps(fs);
        if (err) {
            ext2fs_close(fs);
            return (int)err;
        }
    }
    struct obd_ext4_handle *h = calloc(1, sizeof(*h));
    if (!h) {
        ext2fs_close(fs);
        return ENOMEM;
    }
    h->fs = fs;
    h->writable = writable;
    *out = h;
    return 0;
}

int obd_ext4_close(struct obd_ext4_handle *h) {
    if (!h)
        return 0;
    errcode_t err = 0;
    if (h->writable) {
        h->fs->super->s_state |= EXT2_VALID_FS;
        ext2fs_mark_super_dirty(h->fs);
        err = ext2fs_flush(h->fs);
    }
    errcode_t cerr = ext2fs_close(h->fs);
    free(h);
    return err ? (int)err : (int)cerr;
}

int obd_ext4_mkdir(struct obd_ext4_handle *h, const char *abs_path,
                   uint16_t mode, uint64_t mtime_sec) {
    return (int)ensure_dir_chain(h->fs, abs_path, 1, mode, mtime_sec, NULL);
}

static int dir_is_empty_cb(ext2_ino_t dir, int entry, struct ext2_dir_entry *dirent,
                           int offset, int blocksize, char *buf, void *priv_data) {
    (void)dir;
    (void)entry;
    (void)offset;
    (void)blocksize;
    (void)buf;
    if (dirent->inode == 0)
        return 0;
    int nlen = ext2fs_dirent_name_len(dirent);
    if ((nlen == 1 && dirent->name[0] == '.') ||
        (nlen == 2 && dirent->name[0] == '.' && dirent->name[1] == '.'))
        return 0;
    *(int *)priv_data = 0;
    return DIRENT_ABORT;
}

int obd_ext4_unlink(struct obd_ext4_handle *h, const char *abs_path,
                    uint64_t now_sec) {
    ext2_ino_t parent = 0, ino = 0;
    errcode_t err = ensure_dir_chain(h->fs, abs_path, 0, 0755, now_sec, &parent);
    if (err)
        return (err == EXT2_ET_FILE_NOT_FOUND) ? 0 : (int)err;
    const char *base = path_basename(abs_path);
    if (!*base)
        return EINVAL;
    err = ext2fs_lookup(h->fs, parent, base, (int)strlen(base), NULL, &ino);
    if (err == EXT2_ET_FILE_NOT_FOUND)
        return 0;
    if (err)
        return (int)err;

    struct ext2_inode inode;
    err = ext2fs_read_inode(h->fs, ino, &inode);
    if (err)
        return (int)err;

    int is_dir = LINUX_S_ISDIR(inode.i_mode);
    if (is_dir) {
        int empty = 1;
        err = ext2fs_dir_iterate2(h->fs, ino, 0, NULL, dir_is_empty_cb, &empty);
        if (err)
            return (int)err;
        if (!empty)
            return ENOTEMPTY;
    }

    err = ext2fs_unlink(h->fs, parent, base, ino, 0);
    if (err)
        return (int)err;

    if (is_dir) {
        struct ext2_inode pinode;
        if (ext2fs_read_inode(h->fs, parent, &pinode) == 0 && pinode.i_links_count > 1) {
            pinode.i_links_count--;
            pinode.i_mtime = (uint32_t)now_sec;
            pinode.i_ctime = (uint32_t)now_sec;
            (void)ext2fs_write_inode(h->fs, parent, &pinode);
        }
        if (ext2fs_inode_has_valid_blocks2(h->fs, &inode)) {
            err = ext2fs_punch(h->fs, ino, &inode, NULL, 0, ~0ULL);
            if (err)
                return (int)err;
        }
        inode.i_links_count = 0;
        inode.i_dtime = (uint32_t)now_sec;
        inode.i_blocks = 0;
        ext2fs_inode_alloc_stats2(h->fs, ino, -1, 1);
    } else {
        if (inode.i_links_count > 0)
            inode.i_links_count--;
        if (inode.i_links_count == 0) {
            if (ext2fs_inode_has_valid_blocks2(h->fs, &inode)) {
                err = ext2fs_punch(h->fs, ino, &inode, NULL, 0, ~0ULL);
                if (err)
                    return (int)err;
            }
            inode.i_dtime = (uint32_t)now_sec;
            inode.i_blocks = 0;
            ext2fs_inode_alloc_stats2(h->fs, ino, -1, 0);
        }
    }
    err = ext2fs_write_inode(h->fs, ino, &inode);
    return (int)err;
}

int obd_ext4_put_file(struct obd_ext4_handle *h, const char *abs_path,
                      const char *host_path, uint16_t mode, uint64_t mtime_sec) {
    ext2_ino_t parent = 0;
    errcode_t err = ensure_dir_chain(h->fs, abs_path, 0, 0755, mtime_sec, &parent);
    if (err)
        return (int)err;
    const char *base = path_basename(abs_path);
    if (!*base)
        return EINVAL;

    // Replace existing entry cleanly so freed blocks are returned to the bitmap & discarded.
    ext2_ino_t existing = 0;
    if (ext2fs_lookup(h->fs, parent, base, (int)strlen(base), NULL, &existing) == 0) {
        int urc = obd_ext4_unlink(h, abs_path, mtime_sec);
        if (urc != 0)
            return urc;
    }

    int fd = open(host_path, O_RDONLY);
    if (fd < 0)
        return errno ? errno : EIO;

    ext2_ino_t ino = 0;
    err = ext2fs_new_inode(h->fs, parent, LINUX_S_IFREG | (mode & 0777), 0, &ino);
    if (err) {
        close(fd);
        return (int)err;
    }

    struct ext2_inode inode;
    memset(&inode, 0, sizeof(inode));
    inode.i_mode = LINUX_S_IFREG | (mode & 0777);
    inode.i_uid = 0;
    inode.i_gid = 0;
    inode.i_links_count = 1;
    inode.i_atime = (uint32_t)mtime_sec;
    inode.i_ctime = (uint32_t)mtime_sec;
    inode.i_mtime = (uint32_t)mtime_sec;
    if (ext2fs_has_feature_extents(h->fs->super)) {
        inode.i_flags |= EXT4_EXTENTS_FL;
        struct ext3_extent_header *eh = (struct ext3_extent_header *)inode.i_block;
        eh->eh_magic = ext2fs_cpu_to_le16(EXT3_EXT_MAGIC);
        eh->eh_entries = 0;
        eh->eh_max = ext2fs_cpu_to_le16(4);
        eh->eh_depth = 0;
        eh->eh_generation = 0;
    }

    ext2fs_inode_alloc_stats2(h->fs, ino, +1, 0);
    err = ext2fs_write_new_inode(h->fs, ino, &inode);
    if (err) {
        close(fd);
        return (int)err;
    }

    err = link_with_expand(h->fs, parent, base, ino, EXT2_FT_REG_FILE);
    if (err) {
        close(fd);
        return (int)err;
    }

    ext2_file_t ef = NULL;
    err = ext2fs_file_open(h->fs, ino, EXT2_FILE_WRITE, &ef);
    if (err) {
        close(fd);
        return (int)err;
    }

    const size_t chunk = 1024 * 1024;
    uint8_t *buf = malloc(chunk);
    if (!buf) {
        ext2fs_file_close(ef);
        close(fd);
        return ENOMEM;
    }
    for (;;) {
        ssize_t nr = read(fd, buf, chunk);
        if (nr < 0) {
            err = errno ? errno : EIO;
            break;
        }
        if (nr == 0)
            break;
        size_t pos = 0;
        while (pos < (size_t)nr) {
            unsigned int written = 0;
            err = ext2fs_file_write(ef, buf + pos, (unsigned int)((size_t)nr - pos), &written);
            if (err)
                break;
            pos += written;
        }
        if (err)
            break;
    }
    free(buf);
    close(fd);

    errcode_t ferr = ext2fs_file_flush(ef);
    errcode_t cerr = ext2fs_file_close(ef);
    if (err)
        return (int)err;
    if (ferr)
        return (int)ferr;
    if (cerr)
        return (int)cerr;

    // Re-stamp deterministic mtime/ctime/mode after file close.
    err = ext2fs_read_inode(h->fs, ino, &inode);
    if (!err) {
        inode.i_mode = LINUX_S_IFREG | (mode & 0777);
        inode.i_atime = (uint32_t)mtime_sec;
        inode.i_ctime = (uint32_t)mtime_sec;
        inode.i_mtime = (uint32_t)mtime_sec;
        err = ext2fs_write_inode(h->fs, ino, &inode);
    }
    return (int)err;
}

int obd_ext4_symlink(struct obd_ext4_handle *h, const char *abs_path,
                     const char *target, uint64_t mtime_sec) {
    ext2_ino_t parent = 0;
    errcode_t err = ensure_dir_chain(h->fs, abs_path, 0, 0755, mtime_sec, &parent);
    if (err)
        return (int)err;
    const char *base = path_basename(abs_path);
    if (!*base)
        return EINVAL;
    ext2_ino_t existing = 0;
    if (ext2fs_lookup(h->fs, parent, base, (int)strlen(base), NULL, &existing) == 0) {
        int urc = obd_ext4_unlink(h, abs_path, mtime_sec);
        if (urc != 0)
            return urc;
    }
    err = ext2fs_symlink(h->fs, parent, 0, base, target);
    if (err == EXT2_ET_DIR_NO_SPACE) {
        err = ext2fs_expand_dir(h->fs, parent);
        if (!err)
            err = ext2fs_symlink(h->fs, parent, 0, base, target);
    }
    return (int)err;
}

int obd_ext4_verify_fs(struct obd_ext4_handle *h, int require_git_head, uint64_t *out_inodes_used) {
    struct ext2_inode root_inode;
    errcode_t err = ext2fs_read_inode(h->fs, EXT2_ROOT_INO, &root_inode);
    if (err)
        return (int)err;
    if (!LINUX_S_ISDIR(root_inode.i_mode))
        return ENOTDIR;
    if (require_git_head) {
        ext2_ino_t head_ino = 0;
        err = ext2fs_namei(h->fs, EXT2_ROOT_INO, EXT2_ROOT_INO, "/.git/HEAD", &head_ino);
        if (err)
            return (int)err;
        struct ext2_inode inode;
        err = ext2fs_read_inode(h->fs, head_ino, &inode);
        if (err)
            return (int)err;
        if (EXT2_I_SIZE(&inode) == 0)
            return EIO;
    }
    if (out_inodes_used) {
        *out_inodes_used = (uint64_t)(h->fs->super->s_inodes_count -
                                      h->fs->super->s_free_inodes_count);
    }
    return 0;
}

struct obd_ext4_stat_out {
    uint32_t ino;
    uint16_t mode;
    uint64_t size;
    uint64_t mtime_sec;
};

int obd_ext4_stat(struct obd_ext4_handle *h, const char *abs_path, struct obd_ext4_stat_out *out) {
    if (!h || !abs_path || !out)
        return EINVAL;
    ext2_ino_t ino = EXT2_ROOT_INO;
    if (strcmp(abs_path, "/") != 0 && *abs_path != '\0') {
        errcode_t err = ext2fs_namei(h->fs, EXT2_ROOT_INO, EXT2_ROOT_INO, abs_path, &ino);
        if (err)
            return (int)err;
    }
    struct ext2_inode inode;
    errcode_t err = ext2fs_read_inode(h->fs, ino, &inode);
    if (err)
        return (int)err;
    out->ino = ino;
    out->mode = inode.i_mode;
    out->size = EXT2_I_SIZE(&inode);
    out->mtime_sec = (uint64_t)(uint32_t)inode.i_mtime;
    return 0;
}

typedef int (*obd_ext4_dirent_cb)(const char *name, uint32_t ino, void *ctx);

struct list_dir_ctx {
    obd_ext4_dirent_cb cb;
    void *user_ctx;
    int rc;
};

static int list_dir_iter_cb(ext2_ino_t dir, int entry, struct ext2_dir_entry *dirent,
                            int offset, int blocksize, char *buf, void *priv_data) {
    (void)dir;
    (void)entry;
    (void)offset;
    (void)blocksize;
    (void)buf;
    struct list_dir_ctx *lctx = (struct list_dir_ctx *)priv_data;
    if (dirent->inode == 0)
        return 0;
    int nlen = ext2fs_dirent_name_len(dirent);
    if (nlen <= 0 || nlen >= 256)
        return 0;
    char name[256];
    memcpy(name, dirent->name, (size_t)nlen);
    name[nlen] = '\0';
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0 || strcmp(name, "lost+found") == 0)
        return 0;
    int rc = lctx->cb(name, dirent->inode, lctx->user_ctx);
    if (rc != 0) {
        lctx->rc = rc;
        return DIRENT_ABORT;
    }
    return 0;
}

int obd_ext4_list_dir(struct obd_ext4_handle *h, const char *abs_path,
                      obd_ext4_dirent_cb cb, void *ctx) {
    if (!h || !abs_path || !cb)
        return EINVAL;
    ext2_ino_t dir_ino = EXT2_ROOT_INO;
    if (strcmp(abs_path, "/") != 0 && *abs_path != '\0') {
        errcode_t err = ext2fs_namei(h->fs, EXT2_ROOT_INO, EXT2_ROOT_INO, abs_path, &dir_ino);
        if (err)
            return (int)err;
    }
    struct list_dir_ctx lctx = { cb, ctx, 0 };
    errcode_t err = ext2fs_dir_iterate2(h->fs, dir_ino, 0, NULL, list_dir_iter_cb, &lctx);
    if (err)
        return (int)err;
    return lctx.rc;
}

int obd_ext4_extract_file(struct obd_ext4_handle *h, uint32_t ino, const char *host_path) {
    if (!h || !host_path)
        return EINVAL;
    ext2_file_t ef = NULL;
    errcode_t err = ext2fs_file_open(h->fs, ino, 0, &ef);
    if (err)
        return (int)err;
    int fd = open(host_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        int e = errno ? errno : EIO;
        ext2fs_file_close(ef);
        return e;
    }
    const unsigned int chunk = 256 * 1024;
    uint8_t *buf = malloc(chunk);
    if (!buf) {
        close(fd);
        ext2fs_file_close(ef);
        return ENOMEM;
    }
    for (;;) {
        unsigned int got = 0;
        err = ext2fs_file_read(ef, buf, chunk, &got);
        if (err || got == 0)
            break;
        unsigned int pos = 0;
        while (pos < got) {
            ssize_t nw = write(fd, buf + pos, got - pos);
            if (nw < 0) {
                err = errno ? errno : EIO;
                break;
            }
            pos += (unsigned int)nw;
        }
        if (err)
            break;
    }
    free(buf);
    close(fd);
    errcode_t cerr = ext2fs_file_close(ef);
    return err ? (int)err : (int)cerr;
}

int obd_ext4_readlink(struct obd_ext4_handle *h, uint32_t ino, char *buf, size_t buf_len) {
    if (!h || !buf || buf_len == 0)
        return EINVAL;
    struct ext2_inode inode;
    errcode_t err = ext2fs_read_inode(h->fs, ino, &inode);
    if (err)
        return (int)err;
    uint64_t sz = EXT2_I_SIZE(&inode);
    if (sz >= buf_len)
        return ENAMETOOLONG;
    if (ext2fs_is_fast_symlink(&inode)) {
        memcpy(buf, (const char *)inode.i_block, (size_t)sz);
        buf[sz] = '\0';
        return 0;
    }
    ext2_file_t ef = NULL;
    err = ext2fs_file_open(h->fs, ino, 0, &ef);
    if (err)
        return (int)err;
    unsigned int got = 0;
    err = ext2fs_file_read(ef, buf, (unsigned int)sz, &got);
    ext2fs_file_close(ef);
    if (err)
        return (int)err;
    buf[got] = '\0';
    return 0;
}

int obd_ext4_stat_ino(struct obd_ext4_handle *h, uint32_t ino, struct obd_ext4_stat_out *out) {
    if (!h || !out)
        return EINVAL;
    struct ext2_inode inode;
    errcode_t err = ext2fs_read_inode(h->fs, ino, &inode);
    if (err)
        return (int)err;
    out->ino = ino;
    out->mode = inode.i_mode;
    out->size = EXT2_I_SIZE(&inode);
    out->mtime_sec = (uint64_t)(uint32_t)inode.i_mtime;
    return 0;
}

int obd_ext4_list_dir_by_ino(struct obd_ext4_handle *h, uint32_t dir_ino,
                             obd_ext4_dirent_cb cb, void *ctx) {
    if (!h || !cb)
        return EINVAL;
    struct list_dir_ctx lctx = { cb, ctx, 0 };
    errcode_t err = ext2fs_dir_iterate2(h->fs, dir_ino, 0, NULL, list_dir_iter_cb, &lctx);
    if (err)
        return (int)err;
    return lctx.rc;
}

typedef int (*obd_ext4_chunk_cb)(const uint8_t *data, size_t len, void *ctx);

int obd_ext4_stream_file(struct obd_ext4_handle *h, uint32_t ino,
                         obd_ext4_chunk_cb cb, void *ctx) {
    if (!h || !cb)
        return EINVAL;
    ext2_file_t ef = NULL;
    errcode_t err = ext2fs_file_open(h->fs, ino, 0, &ef);
    if (err)
        return (int)err;
    const unsigned int chunk = 256 * 1024;
    uint8_t *buf = malloc(chunk);
    if (!buf) {
        ext2fs_file_close(ef);
        return ENOMEM;
    }
    int cb_rc = 0;
    for (;;) {
        unsigned int got = 0;
        err = ext2fs_file_read(ef, buf, chunk, &got);
        if (err || got == 0)
            break;
        cb_rc = cb(buf, (size_t)got, ctx);
        if (cb_rc != 0)
            break;
    }
    free(buf);
    errcode_t cerr = ext2fs_file_close(ef);
    if (cb_rc != 0)
        return cb_rc;
    return err ? (int)err : (int)cerr;
}

struct obd_ext4_stream_writer {
    struct obd_ext4_handle *h;
    ext2_file_t ef;
    ext2_ino_t ino;
    uint16_t mode;
    uint64_t mtime_sec;
};

int obd_ext4_stream_begin(struct obd_ext4_handle *h, const char *abs_path,
                          uint16_t mode, uint64_t mtime_sec,
                          struct obd_ext4_stream_writer **out) {
    if (!h || !abs_path || !out)
        return EINVAL;
    ext2_ino_t parent = 0;
    errcode_t err = ensure_dir_chain(h->fs, abs_path, 0, 0755, mtime_sec, &parent);
    if (err)
        return (int)err;
    const char *base = path_basename(abs_path);
    if (!*base)
        return EINVAL;

    ext2_ino_t existing = 0;
    if (ext2fs_lookup(h->fs, parent, base, (int)strlen(base), NULL, &existing) == 0) {
        int urc = obd_ext4_unlink(h, abs_path, mtime_sec);
        if (urc != 0)
            return urc;
    }

    ext2_ino_t ino = 0;
    err = ext2fs_new_inode(h->fs, parent, LINUX_S_IFREG | (mode & 0777), 0, &ino);
    if (err)
        return (int)err;

    struct ext2_inode inode;
    memset(&inode, 0, sizeof(inode));
    inode.i_mode = LINUX_S_IFREG | (mode & 0777);
    inode.i_uid = 0;
    inode.i_gid = 0;
    inode.i_links_count = 1;
    inode.i_atime = (uint32_t)mtime_sec;
    inode.i_ctime = (uint32_t)mtime_sec;
    inode.i_mtime = (uint32_t)mtime_sec;
    if (ext2fs_has_feature_extents(h->fs->super)) {
        inode.i_flags |= EXT4_EXTENTS_FL;
        struct ext3_extent_header *eh = (struct ext3_extent_header *)inode.i_block;
        eh->eh_magic = ext2fs_cpu_to_le16(EXT3_EXT_MAGIC);
        eh->eh_entries = 0;
        eh->eh_max = ext2fs_cpu_to_le16(4);
        eh->eh_depth = 0;
        eh->eh_generation = 0;
    }

    ext2fs_inode_alloc_stats2(h->fs, ino, +1, 0);
    err = ext2fs_write_new_inode(h->fs, ino, &inode);
    if (err)
        return (int)err;

    err = link_with_expand(h->fs, parent, base, ino, EXT2_FT_REG_FILE);
    if (err)
        return (int)err;

    ext2_file_t ef = NULL;
    err = ext2fs_file_open(h->fs, ino, EXT2_FILE_WRITE, &ef);
    if (err)
        return (int)err;

    struct obd_ext4_stream_writer *w = calloc(1, sizeof(*w));
    if (!w) {
        ext2fs_file_close(ef);
        return ENOMEM;
    }
    w->h = h;
    w->ef = ef;
    w->ino = ino;
    w->mode = mode;
    w->mtime_sec = mtime_sec;
    *out = w;
    return 0;
}

int obd_ext4_stream_write(struct obd_ext4_stream_writer *w, const uint8_t *buf, size_t len) {
    if (!w)
        return EINVAL;
    size_t pos = 0;
    while (pos < len) {
        unsigned int chunk = (len - pos) > (1024U * 1024U) ? (1024U * 1024U) : (unsigned int)(len - pos);
        unsigned int written = 0;
        errcode_t err = ext2fs_file_write(w->ef, buf + pos, chunk, &written);
        if (err)
            return (int)err;
        pos += written;
    }
    return 0;
}

int obd_ext4_stream_finish(struct obd_ext4_stream_writer *w) {
    if (!w)
        return 0;
    errcode_t ferr = ext2fs_file_flush(w->ef);
    errcode_t cerr = ext2fs_file_close(w->ef);
    errcode_t err = ferr ? ferr : cerr;
    if (!err) {
        struct ext2_inode inode;
        err = ext2fs_read_inode(w->h->fs, w->ino, &inode);
        if (!err) {
            inode.i_mode = LINUX_S_IFREG | (w->mode & 0777);
            inode.i_atime = (uint32_t)w->mtime_sec;
            inode.i_ctime = (uint32_t)w->mtime_sec;
            inode.i_mtime = (uint32_t)w->mtime_sec;
            err = ext2fs_write_inode(w->h->fs, w->ino, &inode);
        }
    }
    free(w);
    return (int)err;
}

const char *obd_ext4_strerror(int code) {
    return error_message((errcode_t)code);
}
