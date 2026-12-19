/**
 * CYVERION — Universal Browser Local Storage for Project Folders
 * 
 * Provides robust client-side IndexedDB persistence for uploaded source code folders.
 * Features:
 * - Stores all uploaded project files & folder hierarchy directly in browser local storage (IndexedDB).
 * - Enables strict in-browser file patching when vulnerabilities are fixed.
 * - Tracks remediation state to reliably enable GitHub Push buttons.
 * - Seamlessly stages the locally stored and remediated folder in github-publish.html.
 */

(function (window) {
  const DB_NAME = "cyverion_project_store";
  const DB_VERSION = 1;
  const FILES_STORE = "files";
  const META_STORE = "meta";

  let dbPromise = null;

  function openDatabase() {
    if (dbPromise) return dbPromise;
    dbPromise = new Promise((resolve, reject) => {
      const req = window.indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = (e) => {
        const db = e.target.result;
        if (!db.objectStoreNames.contains(FILES_STORE)) {
          db.createObjectStore(FILES_STORE, { keyPath: "path" });
        }
        if (!db.objectStoreNames.contains(META_STORE)) {
          db.createObjectStore(META_STORE, { keyPath: "key" });
        }
      };
      req.onsuccess = (e) => resolve(e.target.result);
      req.onerror = (e) => {
        console.error("[CYVERION Storage] IndexedDB open error:", e);
        reject(e);
      };
    });
    return dbPromise;
  }

  function normalizePath(p) {
    if (!p) return "";
    return p.replace(/\\/g, "/").replace(/^\.\//, "").replace(/^\/+/, "");
  }

  function readFileAsText(file) {
    return new Promise((resolve) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result || "");
      reader.onerror = () => resolve("");
      reader.readAsText(file);
    });
  }

  const CYVERION_FOLDER_STORE = {
    /**
     * Save uploaded files and folder metadata into browser local storage (IndexedDB + localStorage)
     */
    async saveFolder(folderName, fileList) {
      if (!fileList || fileList.length === 0) return null;
      const db = await openDatabase();
      const files = Array.from(fileList);
      
      let cleanFolderName = folderName;
      if (!cleanFolderName || cleanFolderName === ".") {
        const firstRel = files[0].webkitRelativePath || files[0].name || "";
        cleanFolderName = firstRel.includes("/") ? firstRel.split("/")[0] : "my-project";
      }

      let totalBytes = 0;
      const fileObjects = [];

      for (const file of files) {
        const relPath = normalizePath(file.webkitRelativePath || file.name);
        totalBytes += file.size;
        
        let content = "";
        try {
          // Read text for code/manifest files
          content = await readFileAsText(file);
        } catch (e) {
          content = "";
        }

        fileObjects.push({
          path: relPath,
          name: file.name,
          size: file.size,
          type: file.type || "text/plain",
          content: content,
          lastModified: file.lastModified || Date.now(),
          isFixed: false
        });
      }

      // Write files in a single transaction
      await new Promise((resolve, reject) => {
        const tx = db.transaction([FILES_STORE, META_STORE], "readwrite");
        const fStore = tx.objectStore(FILES_STORE);
        const mStore = tx.objectStore(META_STORE);

        // Clear previous files
        fStore.clear();

        fileObjects.forEach(f => fStore.put(f));

        const metaObj = {
          key: "current_project",
          folderName: cleanFolderName,
          fileCount: fileObjects.length,
          totalBytes: totalBytes,
          updatedAt: Date.now(),
          isRemediated: false,
          fixedCount: 0
        };
        mStore.put(metaObj);

        tx.oncomplete = () => resolve();
        tx.onerror = (e) => reject(e);
      });

      // Mirror manifest in localStorage and sessionStorage
      try {
        localStorage.setItem("cyverion_stored_has_folder", "true");
        localStorage.setItem("cyverion_stored_folder_name", cleanFolderName);
        localStorage.setItem("cyverion_stored_file_count", String(fileObjects.length));
        localStorage.setItem("cyverion_stored_total_bytes", String(totalBytes));
        localStorage.setItem("cyverion_stored_is_remediated", "false");
        localStorage.setItem("github_repo_name", cleanFolderName);

        sessionStorage.setItem("folderUploaded", "true");
        sessionStorage.setItem("uploadedFileCount", String(fileObjects.length));
        sessionStorage.setItem("lastUploadedFolderName", cleanFolderName);
        sessionStorage.setItem("github_repo_name", cleanFolderName);
      } catch (e) {
        console.warn("[CYVERION Storage] localStorage quota warning:", e);
      }

      console.log(`[CYVERION Storage] Saved ${fileObjects.length} files (${cleanFolderName}) into browser local storage.`);
      return { folderName: cleanFolderName, fileCount: fileObjects.length, totalBytes };
    },

    /**
     * Check if a folder is stored in browser local storage
     */
    hasStoredFolder() {
      return (
        localStorage.getItem("cyverion_stored_has_folder") === "true" ||
        sessionStorage.getItem("folderUploaded") === "true"
      );
    },

    /**
     * Check if the stored folder has been remediated
     */
    isFolderRemediated() {
      return (
        localStorage.getItem("cyverion_stored_is_remediated") === "true" ||
        sessionStorage.getItem("folderRemediated") === "true"
      );
    },

    /**
     * Retrieve folder metadata from storage
     */
    async getStoredMeta() {
      try {
        const db = await openDatabase();
        const meta = await new Promise((resolve) => {
          const tx = db.transaction([META_STORE], "readonly");
          const req = tx.objectStore(META_STORE).get("current_project");
          req.onsuccess = () => resolve(req.result || null);
          req.onerror = () => resolve(null);
        });

        if (meta) {
          return {
            folderName: meta.folderName || localStorage.getItem("cyverion_stored_folder_name") || "custom-project",
            fileCount: meta.fileCount || parseInt(localStorage.getItem("cyverion_stored_file_count") || "0", 10),
            totalBytes: meta.totalBytes || parseInt(localStorage.getItem("cyverion_stored_total_bytes") || "0", 10),
            isRemediated: meta.isRemediated || localStorage.getItem("cyverion_stored_is_remediated") === "true",
            fixedCount: meta.fixedCount || 0,
            jobId: meta.jobId || sessionStorage.getItem("lastJobId") || ""
          };
        }
      } catch (e) {}

      return {
        folderName: localStorage.getItem("cyverion_stored_folder_name") || sessionStorage.getItem("lastUploadedFolderName") || "custom-project",
        fileCount: parseInt(localStorage.getItem("cyverion_stored_file_count") || sessionStorage.getItem("uploadedFileCount") || "0", 10),
        totalBytes: parseInt(localStorage.getItem("cyverion_stored_total_bytes") || "0", 10),
        isRemediated: localStorage.getItem("cyverion_stored_is_remediated") === "true" || sessionStorage.getItem("folderRemediated") === "true",
        fixedCount: 0,
        jobId: sessionStorage.getItem("lastJobId") || ""
      };
    },

    /**
     * Retrieve all file entries from IndexedDB
     */
    async getAllFiles() {
      const db = await openDatabase();
      return new Promise((resolve) => {
        const tx = db.transaction([FILES_STORE], "readonly");
        const req = tx.objectStore(FILES_STORE).getAll();
        req.onsuccess = () => resolve(req.result || []);
        req.onerror = () => resolve([]);
      });
    },

    /**
     * Strictly update a file's content in browser local storage with a verified patch
     */
    async updateFileFindingPatch(targetFilePath, lineNo, replacementCode) {
      if (!targetFilePath || !replacementCode) return false;
      const db = await openDatabase();
      const normTarget = normalizePath(targetFilePath);

      const files = await this.getAllFiles();
      let matchedFile = files.find(f => {
        const norm = normalizePath(f.path);
        return norm === normTarget || norm.endsWith("/" + normTarget) || normTarget.endsWith("/" + norm) || f.name === normTarget.split("/").pop();
      });

      if (!matchedFile) {
        console.warn(`[CYVERION Storage] Target file "${targetFilePath}" not found in browser local storage to patch.`);
        return false;
      }

      const lines = (matchedFile.content || "").split("\n");
      const targetIndex = Math.max(0, parseInt(lineNo || 1, 10) - 1);

      if (targetIndex < lines.length) {
        lines[targetIndex] = replacementCode;
      } else {
        lines.push(replacementCode);
      }

      matchedFile.content = lines.join("\n");
      matchedFile.size = matchedFile.content.length;
      matchedFile.isFixed = true;
      matchedFile.lastModified = Date.now();

      await new Promise((resolve, reject) => {
        const tx = db.transaction([FILES_STORE, META_STORE], "readwrite");
        tx.objectStore(FILES_STORE).put(matchedFile);

        const mStore = tx.objectStore(META_STORE);
        const mReq = mStore.get("current_project");
        mReq.onsuccess = () => {
          const meta = mReq.result || { key: "current_project" };
          meta.fixedCount = (meta.fixedCount || 0) + 1;
          meta.updatedAt = Date.now();
          mStore.put(meta);
        };

        tx.oncomplete = () => resolve();
        tx.onerror = (e) => reject(e);
      });

      console.log(`[CYVERION Storage] Strictly updated file "${matchedFile.path}" in browser local storage with verified patch.`);
      return true;
    },

    /**
     * Batch update multiple finding patches in browser local storage
     */
    async applyAllFindingPatches(findings) {
      if (!findings || !findings.length) return 0;
      let patchCount = 0;
      for (const f of findings) {
        const path = f.file_path || f.file;
        const fix = f.suggested_fix || f.secure_replacement_code;
        if (path && fix) {
          const ok = await this.updateFileFindingPatch(path, f.line || 1, fix);
          if (ok) patchCount++;
        }
      }
      return patchCount;
    },

    /**
     * Mark stored project folder as completely remediated in browser storage
     */
    async markAllRemediated(fixedCount, jobId) {
      const db = await openDatabase();
      await new Promise((resolve) => {
        const tx = db.transaction([META_STORE], "readwrite");
        const mStore = tx.objectStore(META_STORE);
        const mReq = mStore.get("current_project");
        mReq.onsuccess = () => {
          const meta = mReq.result || { key: "current_project" };
          meta.isRemediated = true;
          meta.remediatedAt = Date.now();
          meta.fixedCount = fixedCount || meta.fixedCount || 0;
          if (jobId) meta.jobId = jobId;
          mStore.put(meta);
        };
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      });

      try {
        localStorage.setItem("cyverion_stored_is_remediated", "true");
        if (jobId) localStorage.setItem("cyverion_stored_job_id", jobId);
        sessionStorage.setItem("folderRemediated", "true");
        sessionStorage.setItem("folderUploaded", "true");
      } catch (e) {}

      console.log(`[CYVERION Storage] Stored project folder marked as FULLY REMEDIATED (Fixed: ${fixedCount}). GitHub Push is active!`);
    },

    /**
     * Replace browser local storage contents with exact AST-verified files from server local storage
     */
    async syncFromServerFiles(serverFiles, folderName, jobId) {
      if (!Array.isArray(serverFiles) || !serverFiles.length) return 0;
      const db = await openDatabase();
      let totalBytes = 0;
      const cleanFolder = folderName || localStorage.getItem("cyverion_stored_folder_name") || "remediated-project";

      const fileObjects = serverFiles.map((sf) => {
        const content = sf.content != null ? String(sf.content) : "";
        const relPath = normalizePath(sf.path || sf.name || "file.txt");
        const sz = sf.size || content.length;
        totalBytes += sz;
        return {
          path: relPath,
          name: sf.name || relPath.split("/").pop(),
          size: sz,
          type: "text/plain",
          content: content,
          lastModified: Date.now(),
          isFixed: true,
        };
      });

      await new Promise((resolve, reject) => {
        const tx = db.transaction([FILES_STORE, META_STORE], "readwrite");
        const fStore = tx.objectStore(FILES_STORE);
        const mStore = tx.objectStore(META_STORE);
        fStore.clear();
        fileObjects.forEach((f) => fStore.put(f));
        mStore.put({
          key: "current_project",
          folderName: cleanFolder,
          fileCount: fileObjects.length,
          totalBytes: totalBytes,
          updatedAt: Date.now(),
          isRemediated: true,
          jobId: jobId || "",
        });
        tx.oncomplete = () => resolve();
        tx.onerror = (e) => reject(e);
      });

      try {
        localStorage.setItem("cyverion_stored_has_folder", "true");
        localStorage.setItem("cyverion_stored_folder_name", cleanFolder);
        localStorage.setItem("cyverion_stored_file_count", String(fileObjects.length));
        localStorage.setItem("cyverion_stored_total_bytes", String(totalBytes));
        if (jobId) localStorage.setItem("cyverion_stored_job_id", jobId);
        sessionStorage.setItem("folderUploaded", "true");
        sessionStorage.setItem("uploadedFileCount", String(fileObjects.length));
      } catch (e) {}

      return fileObjects.length;
    },

    /**
     * Convert stored files from browser local storage into real browser File objects
     * with webkitRelativePath preserved for direct submission to FormData or dropzone
     */
    async exportAsFileList() {
      const files = await this.getAllFiles();
      if (!files || !files.length) return [];

      return files.map(f => {
        const blob = new Blob([f.content || ""], { type: f.type || "text/plain" });
        const fileObj = new File([blob], f.name, {
          type: f.type || "text/plain",
          lastModified: f.lastModified || Date.now()
        });
        Object.defineProperty(fileObj, "webkitRelativePath", {
          value: f.path,
          writable: false
        });
        return fileObj;
      });
    },

    /**
     * Clear all stored files and metadata from browser local storage
     */
    async clearFolder() {
      const db = await openDatabase();
      await new Promise((resolve) => {
        const tx = db.transaction([FILES_STORE, META_STORE], "readwrite");
        tx.objectStore(FILES_STORE).clear();
        tx.objectStore(META_STORE).clear();
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      });

      localStorage.removeItem("cyverion_stored_has_folder");
      localStorage.removeItem("cyverion_stored_folder_name");
      localStorage.removeItem("cyverion_stored_file_count");
      localStorage.removeItem("cyverion_stored_total_bytes");
      localStorage.removeItem("cyverion_stored_is_remediated");
      localStorage.removeItem("cyverion_stored_job_id");

      sessionStorage.removeItem("folderUploaded");
      sessionStorage.removeItem("folderRemediated");
      sessionStorage.removeItem("uploadedFileCount");
      sessionStorage.removeItem("lastUploadedFolderName");

      console.log("[CYVERION Storage] Cleared project folder from browser local storage.");
    }
  };

  window.CYVERION_FOLDER_STORE = CYVERION_FOLDER_STORE;
})(window);
