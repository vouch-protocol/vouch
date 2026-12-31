package com.vouchprotocol.core;

/**
 * A job store that takes reports of tries, such as a {@link VitalsJobStore}.
 * A {@link Guard} with an identity ({@link Guard.Options#identity}) sends its
 * reports here.
 */
public interface ReportTaker {

    /**
     * Send a signed report ({@code job.reportBuild}) with its card.
     *
     * @param reportJson the signed report
     * @param cardJson the job card it is under
     * @return {@code {"counted", "pause"?}}, as JSON text
     */
    String report(String reportJson, String cardJson);
}
