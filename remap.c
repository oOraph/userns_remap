// remap.c
// Create a user namespace and ensure a process running INSIDE that
// namespace has uid/gid 0 mapped to host range host_base..host_base+count-1.
//
// Usage: remap [host_base (100000)] [count (65536)]
// Must be run as root.

#define _GNU_SOURCE
#include <sched.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <unistd.h>
#include <pwd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <time.h>


void die(const char *msg) { perror(msg); exit(EXIT_FAILURE); }

void sleep_ms(long ms) {
    struct timespec req, rem;
    req.tv_sec  = ms / 1000;
    req.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&req, &rem) == -1 && errno == EINTR) {
        req = rem; // resume remaining time if interrupted
    }
}

int check_setgroups(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/setgroups", pid);

    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "Error: Could not open %s: %s\n", path, strerror(errno));
        return EXIT_FAILURE;
    }

    char buf[16];
    if (!fgets(buf, sizeof(buf), f)) {
        fprintf(stderr, "Error: Could not read from %s: %s\n", path, strerror(errno));
        fclose(f);
        return EXIT_FAILURE;
    }
    fclose(f);

    // Ensure we only compare meaningful content
    if (strcmp(buf, "deny\n") == 0) {
        fprintf(stderr, "Process %d has setgroups = deny\n", pid);
        return EXIT_SUCCESS;
    } else {
        fprintf(stderr, "Process %d does NOT have setgroups = deny (got: %s)\n", pid, buf);
        return EXIT_FAILURE;
    }
}

/* write "deny\n" to /proc/<pid>/setgroups */
int deny_setgroups(pid_t pid) {
    char path[128];
    const char *deny = "deny\n";
    size_t deny_len = strlen(deny);
    snprintf(path, sizeof(path), "/proc/%d/setgroups", (int)pid);
    int max_attempts = 3, attempt = 0;
    while(attempt < max_attempts) {
        attempt++;
        int fd = open(path, O_WRONLY);
        if (fd < 0) {
            fprintf(stderr, "warn: unable to open %s, retrying...\n", path);
            sleep_ms(100);
            continue;
        };
        ssize_t w = write(fd, deny, deny_len);
        close(fd);
        if(w != deny_len) {
            fprintf(stderr, "warn: unable to write into %s, retrying...\n", path);
            sleep_ms(100);
            continue;
        }
        return check_setgroups(pid);
    }
    fprintf(stderr, "Unable to write setgroups after %d attempts\n", max_attempts);
    return EXIT_FAILURE;
}

/* direct write to /proc/<pid>/uid_map/gid_map (fallback) */
int write_proc_map_direct(pid_t pid, unsigned long host_base, unsigned long count, const char *which) {
    int attempt = 0, max_attempts = 3;
    char path[128], buf[256];
    snprintf(path, sizeof(path), "/proc/%d/%s_map", (int)pid, which);
    snprintf(buf, sizeof(buf), "0 %lu %lu\n", host_base, count);
    size_t buf_len = strlen(buf);

    while(attempt < max_attempts) {
        attempt++;
        int fd = open(path, O_WRONLY);
        if (fd < 0) {
            fprintf(stderr, "Unable to open file %s\n", path);
            continue;
        }

        ssize_t w = write(fd, buf, strlen(buf));
        close(fd);
        if (w != (ssize_t)buf_len) {
            fprintf(stderr, "Unable to write into file %s properly (%ld != %ld)\n", path, w, buf_len);
            continue;
        }
        return EXIT_SUCCESS;
    }
    fprintf(stderr, "Unable to write into %s after %d attempts\n", path, max_attempts);
    return EXIT_FAILURE;
}

int main(int argc, char **argv) {

    unsigned long host_base = (argc >= 2) ? strtoul(argv[1], NULL, 10) : 100000UL;
    unsigned long count     = (argc >= 3) ? strtoul(argv[2], NULL, 10) : 65536UL;

    uid_t ruid, euid, suid;
    getresuid(&ruid, &euid, &suid);

    fprintf(stderr, "remap: (ruid=%u,euid=%u,suid=%u) host_base=%lu count=%lu\n",
            (unsigned)ruid, (unsigned)euid, (unsigned)suid, host_base, count);

    if (euid != 0) {
        fprintf(stderr, "error: must be run as root\n");
        exit(EXIT_FAILURE);
    }

    /* Make child be owned by owner: set real+eff = owner, saved = 0 */
    if (setresgid(0, 0, 0) < 0) die("setresgid(owner)");
    if (setresuid(0, 0, 0) < 0) die("setresuid(owner)");

    getresuid(&ruid, &euid, &suid);
    fprintf(stderr, "remap: (ruid=%u,euid=%u,suid=%u) host_base=%lu count=%lu\n",
            (unsigned)ruid, (unsigned)euid, (unsigned)suid, host_base, count);

    int child_to_parent[2];
    if (pipe(child_to_parent) < 0) die("pipe");

    int parent_to_child[2];
    if (pipe(parent_to_child) < 0) die("pipe");

    pid_t child = fork();
    if (child < 0) die("fork");

    if (child == 0) {
        /* child: create new user namespace and block */
        close(child_to_parent[0]);
        close(parent_to_child[1]);
        // This will notify the parent that the unshare is processed no matter whether success or failure
        // We do so to decrease the likelyhood of hitting a failure when dealing with the procfs in the parent
        // (write_setgroup, remap...)
        int rc = unshare(CLONE_NEWUSER);
        close(child_to_parent[1]);

        if (rc < 0) {
            perror("child: unshare(CLONE_NEWUSER)");
            exit(EXIT_FAILURE);
        }

        fprintf(stderr, "child: unshare done, waiting for parent notif\n");
        /* block until parent signals via closing/writing pipe */
        char tmp;
        ssize_t r = read(parent_to_child[0], &tmp, 1);  /* blocks until parent notif*/
        close(parent_to_child[0]);

        fprintf(stderr, "child: received parent notif\n");
        /* child will not attempt setresuid/gid; parent will spawn the final process inside the user's ns */
        exit(EXIT_SUCCESS); /* child done (parent will spawn the real process inside the child's userns) */
    }

    fprintf(stderr, "Child pid %u, waiting for unshare done signal\n", (unsigned)child);

    close(child_to_parent[1]);
    close(parent_to_child[0]);

    char tmp;
    ssize_t r = read(child_to_parent[0], &tmp, 1);  /* blocks */
    /* parent close read end, won't be needed anymore */
    close(child_to_parent[0]);
    if(r != 0) {
        close(parent_to_child[1]);
        waitpid(child, NULL, 0);
        die("error waiting for unshare to be processed by child");
    }

    // Unshare has been processed in child, procfs is likely to be ready for us to edit the uid/gid maps properly
    if (deny_setgroups(child) == 0) {
        fprintf(stderr, "parent: child setgroups properly set to deny\n");
    } else {
        fprintf(stderr, "parent: setgroups write failed: errno=%d (%s)\n", errno, strerror(errno));
        close(parent_to_child[1]);
        waitpid(child, NULL, 0);
        exit(EXIT_FAILURE);
    }

    char pidstr[32], base_s[32], cnt_s[32];
    snprintf(pidstr, sizeof(pidstr), "%d", (int)child);
    snprintf(base_s, sizeof(base_s), "%lu", host_base);
    snprintf(cnt_s,  sizeof(cnt_s),  "%lu", count);

    if (write_proc_map_direct(child, host_base, count, "gid") == 0) {
        fprintf(stderr, "parent: direct gid_map write ok\n");
    } else {
        close(parent_to_child[1]);
        waitpid(child, NULL, 0);
        die("Unable to edit gid map properly");
    }

    if (write_proc_map_direct(child, host_base, count, "uid") == 0) {
        fprintf(stderr, "parent: direct uid_map write ok\n");
    } else {
        close(parent_to_child[1]);
        waitpid(child, NULL, 0);
        die("Unable to edit uid map properly");
    }

    /* now parent will enter child's user namespace and spawn the final process as uid 0 there */
    char ns_path[128];
    snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/user", (int)child);
    int nsfd = open(ns_path, O_RDONLY);
    if (nsfd < 0) {
        perror("parent: open child's user ns");
        /* still release child and exit */
        close(parent_to_child[1]);
        waitpid(child, NULL, 0);
        exit(EXIT_FAILURE);
    }

    if (setns(nsfd, CLONE_NEWUSER) < 0) {
        perror("parent: setns(user)");
        close(nsfd);
        close(parent_to_child[1]);
        waitpid(child, NULL, 0);
        exit(EXIT_FAILURE);
    }
    close(nsfd);

    /* We're now in the child's user namespace (from parent context).
       Fork a helper which will adopt uid/gid 0 (these are mapped now) and exec sleep. */

    /* Close the pipe to release the original child (which we exited earlier) */
    fprintf(stderr, "parent: kick out first child %d\n", child);
    close(parent_to_child[1]);
    waitpid(child, NULL, 0);
    fprintf(stderr, "parent: first child %d killed\n", child);

    pid_t inner = fork();

    if (inner < 0) {
        perror("fork inner");
        close(parent_to_child[1]);
        waitpid(child, NULL, 0);
        exit(EXIT_FAILURE);
    }
    if (inner == 0) {
        /* child of parent, inside the child's user ns */
        if (setresgid(0,0,0) < 0) {
            perror("inner: setresgid(0)");
            exit(EXIT_FAILURE);
        }
        if (setresuid(0,0,0) < 0) {
            perror("inner: setresuid(0)");
            exit(EXIT_FAILURE);
        }
        execlp("sh", "sh", NULL);
        perror("inner: exec");
        exit(EXIT_FAILURE);
    }

    /* reparenting: original child exited after unblocking; we keep the inner process around */
    /* print inner pid and mapping */
    fprintf(stderr, "parent: spawned helper inside child's userns pid=%d\n", (int)inner);

    /* print maps for verification */
    char path[128], buf[1024];
    int fd;
    snprintf(path, sizeof(path), "/proc/%d/uid_map", (int)inner);
    fd = open(path, O_RDONLY);
    if (fd >= 0) {
        r = read(fd, buf, sizeof(buf)-1);
        if (r > 0) { buf[r] = '\0'; fprintf(stderr, "/proc/%d/uid_map:\n%s", (int)inner, buf); }
        close(fd);
    } else fprintf(stderr, "/proc/%d/uid_map: (not readable)\n", (int)inner);

    snprintf(path, sizeof(path), "/proc/%d/gid_map", (int)inner);
    fd = open(path, O_RDONLY);
    if (fd >= 0) {
        r = read(fd, buf, sizeof(buf)-1);
        if (r > 0) { buf[r] = '\0'; fprintf(stderr, "/proc/%d/gid_map:\n%s", (int)inner, buf); }
        close(fd);
    } fprintf(stderr, "/proc/%d/gid_map: (not readable)\n", (int)inner);
        /* wait for the helper (sleep) or let user kill it */
    int st;
    waitpid(inner, &st, 0);
    fprintf(stderr, "parent: helper exited, status=%d\n", st);
    exit(st);
}
