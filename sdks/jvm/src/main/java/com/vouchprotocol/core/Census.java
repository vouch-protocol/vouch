package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.util.List;
import java.util.Map;

/** An operator's enrolled devices for one period (new in the next release). */
public final class Census {
    private final String operator;
    private final String root;
    private final long cardinality;
    private final List<String> deviceDids;
    private final String commitmentDigest;

    Census(Map<String, Object> census) {
        this.operator = LimitRules.text(census.get("operator"));
        this.root = LimitRules.text(census.get("root"));
        Object count = census.get("cardinality");
        if (!(count instanceof Long) && !(count instanceof Integer)) throw LimitRules.noStep();
        this.cardinality = ((Number) count).longValue();
        this.deviceDids = List.copyOf(GuardNative.texts(census.get("deviceDids")));
        this.commitmentDigest = LimitRules.text(census.get("commitmentDigest"));
    }

    /** The operator's DID. */
    public String operator() {
        return operator;
    }

    /** The root of the tree over the enrollments. */
    public String root() {
        return root;
    }

    /** How many devices there are. */
    public long cardinality() {
        return cardinality;
    }

    /** The devices, in order. */
    public List<String> deviceDids() {
        return deviceDids;
    }

    /** The digest of the commitment, which records name a census by. */
    public String commitmentDigest() {
        return commitmentDigest;
    }

    /** What is published, as JSON: the operator, the root and the number of devices. */
    public String commitmentJson() {
        return GuardNative.write(map("operator", operator, "root", root, "cardinality", cardinality));
    }

    /**
     * Whether a device is in this census.
     *
     * @param deviceDid the device
     * @return true when it is
     */
    public boolean contains(String deviceDid) {
        return deviceDids.contains(deviceDid);
    }

    Map<String, Object> toMap() {
        return map("operator", operator, "root", root, "cardinality", cardinality, "deviceDids", deviceDids,
                "commitmentDigest", commitmentDigest);
    }
}
