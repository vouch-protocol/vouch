package com.vouchprotocol.core;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The job counter in one folder on this computer, shared by every guard on
 * it (Linux, macOS and Windows). The core does each take in one locked step
 * on the folder, so two guards never count the same slot twice.
 *
 * <pre>
 *   FileJobStore store = new FileJobStore(storeId, "/srv/jobs/" + storeId, true);
 * </pre>
 */
public final class FileJobStore implements JobStore {

    /** The file the signed card is kept in, beside its counts. */
    static final String CARD_FILE = "card.json";

    private final String storeId;
    private final String folder;

    /**
     * The store in its default folder, {@code $VOUCH_DIR/jobs/<storeId>}
     * (default {@code ~/.vouch/jobs/<storeId>}). It is not made: a store that
     * is not there refuses every job call.
     *
     * @param storeId the store's id ({@code st_...}), as the card's {@code countedAt.store}
     */
    public FileJobStore(String storeId) {
        this(storeId, null, false);
    }

    /**
     * The store in a folder. It is not made.
     *
     * @param storeId the store's id
     * @param folder the store's folder, or null for the default one
     */
    public FileJobStore(String storeId, String folder) {
        this(storeId, folder, false);
    }

    /**
     * The store in a folder, made when {@code create} is true.
     *
     * @param storeId the store's id
     * @param folder the store's folder, or null for the default one
     * @param create make the store (its parent folder too, readable by you alone)
     * @throws Vouch.VouchException when the store cannot be made
     */
    public FileJobStore(String storeId, String folder, boolean create) {
        if (storeId == null || storeId.isEmpty()) {
            throw new IllegalArgumentException("a job store needs its id, as the card's countedAt.store names it");
        }
        this.storeId = storeId;
        Path where = folder != null ? Paths.get(folder) : jobsFolder().resolve(storeId);
        this.folder = where.toAbsolutePath().normalize().toString();
        if (create) {
            makeParent(Paths.get(this.folder).getParent());
            Job.ask("job.storeOpen", "folder", this.folder, "storeId", storeId, "create", true);
        }
    }

    @Override
    public String storeId() {
        return storeId;
    }

    /**
     * The store's folder.
     *
     * @return its whole path
     */
    public String folder() {
        return folder;
    }

    @Override
    public String take(String checkJson, String argumentsJson, String now) {
        try {
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("folder", folder);
            request.put("check", JsonReader.objectStrict(checkJson));
            request.put("arguments", JsonReader.objectStrict(argumentsJson == null ? "{}" : argumentsJson));
            request.put("now", now != null ? now : Job.time(Instant.now()));
            return GuardNative.write(Job.ask("job.storeTake", request));
        } catch (RuntimeException e) {
            return unavailable(e);
        }
    }

    @Override
    public String free(String checkJson) {
        try {
            return GuardNative.write(Job.ask("job.storeFree", "folder", folder, "check",
                    JsonReader.objectStrict(checkJson)));
        } catch (RuntimeException e) {
            return unavailable(e);
        }
    }

    @Override
    public void stop(String stopJson, String cardJson, String now) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("folder", folder);
        request.put("storeId", storeId);
        if (stopJson != null) {
            request.put("stop", JsonReader.objectStrict(stopJson));
            request.put("card", JsonReader.objectStrict(cardJson == null ? "{}" : cardJson));
            request.put("now", now != null ? now : Job.time(Instant.now()));
        }
        Job.ask("job.storeStop", request);
    }

    @Override
    public String read() {
        return GuardNative.write(Job.ask("job.storeRead", "folder", folder, "storeId", storeId));
    }

    @Override
    public void approve(long n, String approvalJson, String cardJson, String now) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("folder", folder);
        request.put("storeId", storeId);
        request.put("n", n);
        request.put("approval", JsonReader.objectStrict(approvalJson));
        request.put("card", JsonReader.objectStrict(cardJson));
        request.put("now", now != null ? now : Job.time(Instant.now()));
        Job.ask("job.storeApprove", request);
    }

    /** Keep the signed card beside its counts, for {@code vouch job} to show. */
    void keepCard(String cardJson) {
        try {
            Files.write(Paths.get(folder, CARD_FILE), cardJson.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new Vouch.VouchException("the card could not be kept beside its counts: " + e.getMessage());
        }
    }

    private static String unavailable(RuntimeException e) {
        String why = e instanceof Vouch.VouchException || e instanceof IllegalArgumentException
                ? String.valueOf(e.getMessage()) : e.getClass().getSimpleName();
        return "{\"answer\":\"unavailable\",\"why\":" + GuardNative.write(why) + "}";
    }

    /** Where job counters live: {@code $VOUCH_DIR/jobs}, else {@code ~/.vouch/jobs}, read each time. */
    static Path jobsFolder() {
        Map<String, String> env = AgentIdentity.environmentSource.apply(null);
        String base = env.get("VOUCH_DIR") == null ? "" : env.get("VOUCH_DIR").trim();
        if (base.isEmpty()) base = "~/.vouch";
        if (base.equals("~") || base.startsWith("~/") || base.startsWith("~\\")) {
            String home = env.get("HOME");
            if (home == null || home.isEmpty()) home = env.get("USERPROFILE");
            if (home == null || home.isEmpty()) home = System.getProperty("user.home");
            base = home + base.substring(1);
        }
        return Paths.get(base, "jobs").toAbsolutePath();
    }

    private static void makeParent(Path parent) {
        if (parent == null || Files.isDirectory(parent)) return;
        try {
            if (FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
                Files.createDirectories(parent, PosixFilePermissions.asFileAttribute(
                        PosixFilePermissions.fromString("rwx------")));
            } else {
                Files.createDirectories(parent);
            }
        } catch (IOException e) {
            throw new Vouch.VouchException("the folder for job counters could not be made: " + e.getMessage());
        }
    }
}
