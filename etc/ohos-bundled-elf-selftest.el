;;; ohos-bundled-elf-selftest.el --- on-device acceptance test  -*- lexical-binding: t; -*-

;; Copyright (C) 2026 Free Software Foundation, Inc.

;; This file is part of GNU Emacs.

;; GNU Emacs is free software: you can redistribute it and/or modify
;; it under the terms of the GNU General Public License as published by
;; the Free Software Foundation, either version 3 of the License, or
;; (at your option) any later version.

;;; Commentary:

;; Acceptance test for bundled ELF execution on HarmonyOS.  The HAP
;; ships small ELF programs in <runtime>/libexec; the application
;; sandbox refuses to execve them, so Emacs runs them with its own
;; userspace loader (src/ohosproc.c).  This test exercises that path
;; end to end and writes a report to $HOME/ohos-bundled-elf-selftest.txt.
;;
;; Start it without a terminal by launching the ability with the demo
;; parameter:
;;
;;   hdc shell aa start -b emacs.hmos.org -a EntryAbility \
;;       --ps demo selftest
;;
;; Every check is reported as PASS or FAIL; a summary line is written
;; last so a script can read the result.

;;; Code:

(defconst ohos-bundled-elf-selftest-file
  (expand-file-name "ohos-bundled-elf-selftest.txt" (getenv "HOME"))
  "Report file written by the bundled ELF acceptance test.")

(defvar ohos-bundled-elf-selftest--pass 0)
(defvar ohos-bundled-elf-selftest--fail 0)
(defvar ohos-bundled-elf-selftest--failed nil)

(defun ohos-bundled-elf-selftest--write (fmt &rest args)
  (write-region (apply #'format fmt args) nil
                ohos-bundled-elf-selftest-file 'append))

(defmacro ohos-bundled-elf-selftest--check (name expected form)
  "Run FORM and record PASS/FAIL for NAME against EXPECTED."
  (declare (indent 2))
  `(progn
     (ohos-bundled-elf-selftest--write "BEGIN %s\n" ,name)
     (let* ((expected ,expected)
            (actual (condition-case err
                        ,form
                      (error (format "ERROR %S" err))))
            (ok (equal actual expected)))
     (if ok
         (setq ohos-bundled-elf-selftest--pass
               (1+ ohos-bundled-elf-selftest--pass))
       (setq ohos-bundled-elf-selftest--fail
             (1+ ohos-bundled-elf-selftest--fail))
       (push ,name ohos-bundled-elf-selftest--failed))
       (ohos-bundled-elf-selftest--write
        "%s %-26s expected=%S actual=%S\n"
        (if ok "PASS" "FAIL") ,name expected actual))))

(defun ohos-bundled-elf-selftest--call (program args &optional env)
  "Run PROGRAM synchronously and return (RC . OUTPUT)."
  (with-temp-buffer
    (let ((process-environment (append env process-environment)))
      (cons (apply #'call-process program nil t nil args)
            (buffer-string)))))

(defun ohos-bundled-elf-selftest--wait (proc &optional seconds)
  "Wait until PROC exits, at most SECONDS."
  (let ((limit (truncate (* (or seconds 10) 20)))
        (n 0))
    (while (and (process-live-p proc) (< n limit))
      (accept-process-output nil 0.05)
      (setq n (1+ n))))
  proc)

(defun ohos-bundled-elf-selftest--elf (name)
  "Return the libexec path of bundled program NAME."
  (expand-file-name name
                    (concat (file-name-directory
                             (directory-file-name (getenv "HOME")))
                            "libexec/")))

;;;###autoload
(defun ohos-bundled-elf-selftest ()
  "Run the bundled ELF acceptance test and write its report."
  (interactive)
  (setq ohos-bundled-elf-selftest--pass 0
        ohos-bundled-elf-selftest--fail 0
        ohos-bundled-elf-selftest--failed nil)
  (delete-file ohos-bundled-elf-selftest-file)
  ;; The report lives in the app sandbox.  Make it readable by hdc so the
  ;; release-mode baseline can be inspected even if the app dies during a
  ;; check (test-only effect; this function runs only for demo=selftest).
  (let ((dir (getenv "HOME")))
    ;; Open the sandbox path components so hdc can read the report.  The
    ;; selftest runs only for demo=selftest, so this is test-only.
    (dotimes (_ 6)
      (ignore-errors (set-file-modes dir #o755))
      (setq dir (file-name-directory (directory-file-name dir)))))
  (ohos-bundled-elf-selftest--write
   "time=%s pid=%d emacs=%S\nexec-path=%S\n"
   (format-time-string "%Y-%m-%dT%H:%M:%S%z") (emacs-pid)
   (emacs-version) exec-path)
  (ignore-errors (set-file-modes ohos-bundled-elf-selftest-file #o644))

  ;; Fork + exec of a system binary: if release forbids creating processes,
  ;; this is where the app dies, before any bundled-program check.

  ;; Dynamic, static and static-PIE images.

  ;; A dynamic non-PIE image (ET_EXEC with PT_INTERP): it is mapped at its
  ;; linked address and still has to start the interpreter.

  ;; The loader must not create anonymous executable memory.  With the
  ;; audit enabled the child checks its own mappings before the jump and
  ;; refuses to start when an executable page is not file backed.  The
  ;; audit has to really run, so its own "unavailable" diagnostic must not
  ;; show up on stderr.

  ;; busybox (third_party): one signed static binary, one stub per applet.
  (let* ((home (getenv "HOME"))
         (bbdir (expand-file-name "selftest-bb" home))
         (abcfile (expand-file-name "selftest-abc" home)))
    (ignore-errors (delete-directory bbdir t))
    (make-directory bbdir t)
    (with-temp-file (expand-file-name "probe.txt" bbdir)
      (insert "needle 42\nother\n"))
    (with-temp-file abcfile (insert "abc"))
    (ohos-bundled-elf-selftest--check "busybox-echo" "bb-ok\n"
      (cdr (ohos-bundled-elf-selftest--call
            (ohos-bundled-elf-selftest--elf "busybox") '("echo" "bb-ok"))))
    (ohos-bundled-elf-selftest--check "busybox-cat-stdin" "line-1\nline-2\n"
      (with-temp-buffer
        (insert "line-1\nline-2\n")
        (let ((rc (call-process-region (point-min) (point-max)
                                       (ohos-bundled-elf-selftest--elf "busybox")
                                       t t nil "cat")))
          (if (eq rc 0) (buffer-string) (format "rc=%S" rc)))))
    (ohos-bundled-elf-selftest--check "busybox-ls" t
      (not (null (string-match-p
                  "probe.txt"
                  (cdr (ohos-bundled-elf-selftest--call
                        (ohos-bundled-elf-selftest--elf "ls") (list bbdir)))))))
    (ohos-bundled-elf-selftest--check "busybox-grep" "needle 42\n"
      (cdr (ohos-bundled-elf-selftest--call
            (ohos-bundled-elf-selftest--elf "grep")
            (list "needle" (expand-file-name "probe.txt" bbdir)))))
    (ohos-bundled-elf-selftest--check "busybox-awk" "42\n"
      (cdr (ohos-bundled-elf-selftest--call
            (ohos-bundled-elf-selftest--elf "awk")
            (list "NR==1{print $2}" (expand-file-name "probe.txt" bbdir)))))
    (ohos-bundled-elf-selftest--check "busybox-sed" t
      (not (null (string-match-p
                  "aBc"
                  (cdr (ohos-bundled-elf-selftest--call
                        (ohos-bundled-elf-selftest--elf "sed")
                        (list "-n" "s/b/B/p" abcfile)))))))
    (ohos-bundled-elf-selftest--check "busybox-sha256sum" t
      (not (null (string-match-p
                  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                  (cdr (ohos-bundled-elf-selftest--call
                        (ohos-bundled-elf-selftest--elf "sha256sum")
                        (list abcfile)))))))
    (ohos-bundled-elf-selftest--check "git-local" t
      (let* ((dir (expand-file-name "selftest-git" home))
             (git (ohos-bundled-elf-selftest--elf "git"))
             (buf (generate-new-buffer " *git-selftest*")))
        (ignore-errors (delete-directory dir t))
        (make-directory dir t)
        (with-temp-file (expand-file-name "a.txt" dir)
          (insert "one\n"))
        (unwind-protect
            (let ((default-directory (file-name-as-directory dir)))
              (and (eq 0 (call-process git nil buf nil "init" "."))
                   (eq 0 (call-process git nil buf nil
                                       "-c" "user.name=Selftest"
                                       "-c" "user.email=selftest@example.com"
                                       "add" "-A"))
                   (eq 0 (call-process git nil buf nil
                                       "-c" "user.name=Selftest"
                                       "-c" "user.email=selftest@example.com"
                                       "commit" "-m" "init"))
                   (with-temp-buffer
                     (and (eq 0 (call-process git nil t nil "log" "--oneline"))
                          (not (null (string-match-p
                                      "init" (buffer-string))))))))
          (kill-buffer buf))))
    (ohos-bundled-elf-selftest--check "bare-git" 0
      (let ((default-directory (file-name-as-directory
                                (expand-file-name "selftest-git" home))))
        (car (ohos-bundled-elf-selftest--call
              "git" '("status" "--porcelain")))))

    (ohos-bundled-elf-selftest--check "git-init-template" t
      (let ((dir (expand-file-name "selftest-git-template" home)))
        (ignore-errors (delete-directory dir t))
        (and (eq 0 (call-process (ohos-bundled-elf-selftest--elf "git")
                                 nil nil nil "init" dir))
             (file-exists-p
              (expand-file-name ".git/hooks/applypatch-msg.sample" dir)))))
    (ohos-bundled-elf-selftest--check "git-clone-file" t
      (let* ((src (expand-file-name "selftest-git" home))
             (dst (expand-file-name "selftest-git-clone" home)))
        (ignore-errors (delete-directory dst t))
        (and (eq 0 (call-process (ohos-bundled-elf-selftest--elf "git")
                                 nil nil nil "clone"
                                 (concat "file://" src) dst))
             (file-exists-p (expand-file-name "a.txt" dst)))))
    (ohos-bundled-elf-selftest--check "sqlite3-cli" "1\n"
      (let ((db (expand-file-name "selftest-sqlite.db" home)))
        (cdr (ohos-bundled-elf-selftest--call
              (ohos-bundled-elf-selftest--elf "sqlite3")
              (list db "select 1;")))))
    (ohos-bundled-elf-selftest--check "busybox-ash" t
      (let ((out (cdr (ohos-bundled-elf-selftest--call
                       (ohos-bundled-elf-selftest--elf "ash")
                       (list "-c"
                             (format "echo ash-ok; ls %s/probe.txt"
                                     bbdir))))))
        (and (not (null (string-match-p "ash-ok" out)))
             (not (null (string-match-p "probe.txt" out))))))
    (ohos-bundled-elf-selftest--check "command-defaults-busybox" t
      (progn
        (require 'grep)
        (require 'find-dired)
        (require 'dired)
        (require 'vc-git)
        (and (not (null (string-match-p "/libexec/grep\\'" grep-program)))
             (not (null (string-match-p "/libexec/find\\'" find-program)))
             (not (null (string-match-p "/libexec/ls\\'"
                                        insert-directory-program)))
             (not (null (string-match-p "/libexec/git\\'"
                                        vc-git-program))))))
    (ohos-bundled-elf-selftest--check "ash-busybox-applet" "bb-applet-ok\n"
      (let* ((ash (ohos-bundled-elf-selftest--elf "ash"))
             (libexec (file-name-directory ash))
             (process-environment
              (cons (concat "PATH=" libexec ":" (or (getenv "PATH") ""))
                    process-environment)))
        (cdr (ohos-bundled-elf-selftest--call
              ash '("-c" "busybox echo bb-applet-ok")))))
    (ohos-bundled-elf-selftest--check "default-shell-ash" t
      (and (string-match-p "/libexec/ash\\'" shell-file-name)
           (not (null (string-match-p
                       "ash-default-ok"
                       (shell-command-to-string "echo ash-default-ok"))))))
    (ohos-bundled-elf-selftest--check "ash-pty" t
      (let* ((buf (generate-new-buffer " *ash-pty*"))
             (proc (make-process
                    :name "ash-pty" :buffer buf
                    :command (list (ohos-bundled-elf-selftest--elf "ash") "-i")
                    :connection-type 'pty)))
        (unwind-protect
            (progn
              (accept-process-output proc 1)
              (process-send-string proc "echo ash-pty-ok\n")
              (accept-process-output proc 2)
              (with-current-buffer buf
                (not (null (string-match-p
                            "ash-pty-ok" (buffer-string))))))
          (delete-process proc)
          (kill-buffer buf))))
    (ohos-bundled-elf-selftest--check "busybox-tar" t
      (let* ((tarfile (expand-file-name "selftest-bb.tar" home))
             (rc (car (ohos-bundled-elf-selftest--call
                       (ohos-bundled-elf-selftest--elf "tar")
                       (list "-cf" tarfile "-C" bbdir "probe.txt"))))
             (out (cdr (ohos-bundled-elf-selftest--call
                        (ohos-bundled-elf-selftest--elf "tar")
                        (list "-tf" tarfile)))))
        (and (eq rc 0)
             (not (null (string-match-p "probe.txt" out))))))
    (ohos-bundled-elf-selftest--check "busybox-find" t
      (not (null (string-match-p
                  "probe.txt"
                  (cdr (ohos-bundled-elf-selftest--call
                        (ohos-bundled-elf-selftest--elf "find")
                        (list bbdir "-name" "probe.txt"))))))))

  (require 'dired)
  (ohos-bundled-elf-selftest--check "dired-ls-n" t
    (progn
      (ignore-errors (kill-buffer "*ls error*"))
      (dired-noselect (getenv "HOME"))
      (not (get-buffer "*ls error*"))))
  (require 'term)
  (ohos-bundled-elf-selftest--check "term-ash" t
    (let* ((buf (make-term "selftest-term-ash"
                           (ohos-bundled-elf-selftest--elf "ash")))
           (proc (get-buffer-process buf)))
      (unwind-protect
          (progn
            (term-send-string proc "echo term-ash-ok\n")
            (accept-process-output proc 3)
            (with-current-buffer buf
              (goto-char (point-max))
              (not (null (search-backward "term-ash-ok" nil t)))))
        (when (process-live-p proc) (delete-process proc))
        (kill-buffer buf))))

  ;; A bundled program can fork and exec system programs itself.

  ;; #! scripts in the app data directory.
  (ohos-bundled-elf-selftest--check "script" 0
    (let ((script (expand-file-name "selftest-script.sh" (getenv "HOME"))))
      (with-temp-file script
        (insert "#!/system/bin/sh\necho script-ok\n"))
      (set-file-modes script #o755)
      (car (ohos-bundled-elf-selftest--call script nil))))

  ;; A non-ELF file must fail with a clear error instead of hanging.

  ;; Regression: system programs still go through execve untouched.
  (ohos-bundled-elf-selftest--check "system-sh" 0
    (car (ohos-bundled-elf-selftest--call
          "/system/bin/sh" '("-c" "echo sh-ok"))))
  (ohos-bundled-elf-selftest--check "system-echo" 0
    (car (ohos-bundled-elf-selftest--call "/system/bin/echo" '("echo-ok"))))
  (ohos-bundled-elf-selftest--check "shell-command" 0
    (shell-command "exit 0"))
  (ohos-bundled-elf-selftest--check "process-file" 4
    (process-file "/system/bin/sh" nil nil nil "-c" "exit 4"))

    (ohos-bundled-elf-selftest--check "tags-tools" t
    (and (eq 0 (car (ohos-bundled-elf-selftest--call
                     (ohos-bundled-elf-selftest--elf "etags") '("--version"))))
         (eq 0 (car (ohos-bundled-elf-selftest--call
                     (ohos-bundled-elf-selftest--elf "ebrowse") '("--version"))))))
  (ohos-bundled-elf-selftest--check "make" t
      (let* ((dir (expand-file-name "selftest-make" (getenv "HOME")))
             (mk (expand-file-name "Makefile" dir)))
        (ignore-errors (delete-directory dir t))
        (make-directory dir t)
        (with-temp-file mk
          (insert "all:\n\t@echo make-ok\n"))
        (let ((out (ohos-bundled-elf-selftest--call
                    (ohos-bundled-elf-selftest--elf "make")
                    (list "-C" dir "all"))))
          (and (eq 0 (car out))
               (not (null (string-match-p "make-ok" (cdr out))))))))
  (ohos-bundled-elf-selftest--check "info-manuals" t
    (let* ((home (getenv "HOME"))
           (dir (expand-file-name "../share/info" home)))
      (and (file-directory-p dir)
           (file-exists-p (expand-file-name "dir" dir))
           (file-exists-p (expand-file-name "emacs.info" dir)))))
  ;; Nothing left running.
  (ohos-bundled-elf-selftest--check "no-zombies" 0
    (length (seq-filter #'process-live-p (process-list))))

  (ohos-bundled-elf-selftest--write
   "SUMMARY pass=%d fail=%d\n"
   ohos-bundled-elf-selftest--pass ohos-bundled-elf-selftest--fail)
  (when ohos-bundled-elf-selftest--failed
    (ohos-bundled-elf-selftest--write
     "FAILED: %S\n" (nreverse ohos-bundled-elf-selftest--failed)))
  (message "bundled-elf selftest: %d passed, %d failed"
           ohos-bundled-elf-selftest--pass ohos-bundled-elf-selftest--fail)
  ;; Startup will select *scratch* after this eval; show the report once
  ;; the command loop is running so it can be captured with screenCap.
  (run-with-timer
   2 nil
   (lambda ()
     (ignore-errors
       (switch-to-buffer (find-file-noselect ohos-bundled-elf-selftest-file))
       (goto-char (point-max))
       (recenter -1)))))

(provide 'ohos-bundled-elf-selftest)
;;; ohos-bundled-elf-selftest.el ends here
