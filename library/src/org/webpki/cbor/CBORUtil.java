/*
 *  Copyright 2006-2024 WebPKI.org (https://webpki.org).
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *      https://apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */
package org.webpki.cbor;

import java.time.Instant;
import java.time.OffsetDateTime;

import java.time.format.DateTimeFormatter;

import org.webpki.util.Float64Stringifier;

import static org.webpki.cbor.CBORInternal.*;

/**
 * Utility methods.
 */
public class CBORUtil {

    private CBORUtil() {} 

    /**
     * Create <code>DateTime</code> object.
     * 
     * <div style='margin-top:0.5em'>
     * This method creates a date/time string in the ISO format described in section 5.6&nbsp;of 
     * [<a href='https://www.rfc-editor.org/rfc/rfc3339.html#section-5.6' class='webpkilink'>RFC3339</a>].
     * The string is subsequently wrapped in a {@link CBORString} object.</div>
     * <div style='margin-top:0.5em'>
     * If <code>offsetDateTime</code> is not within
     * the range <code style='white-space:nowrap'>"1970-01-01T00:00:00Z"</code> to
     * <code style='white-space:nowrap'>"9999-12-31T23:59:59Z"</code>,
     * a {@link CBORException} is thrown .</div>
     * <div style='margin-top:0.5em'>
     * If <code>subsecond</code> is <code>true</code> the date/time string will feature
     * up to 9 digits of subsecond data (<code>.nnnnnnnnn</code>) as well.</div>
     * <div style='margin-top:0.5em'>Sample code:</div>
     * <div style='margin:0.3em 0 0 1.2em'>
     * <code>CBORString dateTime = CBORUtil.createDateTime(OffsetDateTime.now(), true, false);<br>
     * System.out.println(dateTime.toString());&nbsp;&nbsp;// Diagnostic notation<br>
     * <span style='color:#007fdd'>"2025-12-05T13:55:42.418+01:00"</span></code></div>
     * @see CBORObject#getDateTime()
     * @param offsetDateTime DateTime source object.
     * @param subsecond <div style='margin-left:2em'>
     * If <code>subsecond</code> is <code>true</code>,
     * the subsecond data of the <code>offsetDateTime</code> object will be
     * featured in the created time object.  If <code>subsecond</code> is <code>false</code>
     * roundimg is performed.</div>
     * @param utc <div style='margin-left:2em'>
     * If <code>utc</code> is <code>true</code>,
     * the <code>UTC</code> time zone (denoted by a terminating <code>Z</code>) will be used,
     * else the local time followed by the <code>UTC</code> offset
     * (<code>&plusmn;hh:mm</code>) will be used.</div>

     * @return {@link CBORString}
     * @throws CBORException
     */
    public static CBORString createDateTime(OffsetDateTime offsetDateTime,
                                            boolean subsecond, boolean utc) {
        // Verify that time is within the permitted range.
        long instantMillis = instantDateTimeToMillisCheck(offsetDateTime);
        // Suppressing subseconds may require rounding.
        if ((timeRound(instantMillis, subsecond) / 1000) != (instantMillis / 1000)) {
            offsetDateTime = offsetDateTime.plusSeconds(1);
        }
        String dateTime = offsetDateTime.format(utc ?
                      DateTimeFormatter.ISO_INSTANT : DateTimeFormatter.ISO_OFFSET_DATE_TIME);
        // We may have "2026-11-27T06:50:15.39034+01:00" or "2026-11-27T06:50:14.39034Z".
        if (!subsecond && dateTime.charAt(19) == '.') {
            // Remove subseconds.
            dateTime = dateTime.substring(0, 19) + 
                       dateTime.substring(dateTime.endsWith("Z") ? 
                                           dateTime.length() - 1 : dateTime.length() - 6);
        }
        return new CBORString(dateTime);
    }

    /**
     * Create <code>EpochTime</code> object.
     * 
     * <div style='margin-top:0.5em'>
     * This method creates an Epoch
     * [<a href='https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap04.html#tag_04_19'
     * class='webpkilink'>TIME</a>] time stamp.</div>
     * <div style='margin-top:0.5em'>
     * If <code>instant</code> is not within
     * the range <span style='white-space:nowrap'><code>0</code>
     * (<code>"1970-01-01T00:00:00Z"</code>)</span> to
     * <span style='white-space:nowrap'><code>253402300799</code> 
     * (<code>"9999-12-31T23:59:59Z"</code>)</span>,
     * a {@link CBORException} is thrown.</div>
     * <div style='margin-top:0.5em'>
     * If <code>subsecond</code> is <code>true</code> a {@link CBORFloat}
     * object holding seconds with a milliseconds fraction will be created,
     * else a {@link CBORInt} object holding seconds will be created.</div>
     * <div style='margin-top:0.5em'>Sample code:</div>
     * <div style='margin:0.3em 0 0 1.2em'>
     * <code>CBORObject epochTime = CBORUtil.createEpochTime(Instant.now(), false);<br>
     * System.out.println(epochTime.toString());&nbsp;&nbsp;// Diagnostic notation<br>
     * <span style='color:#007fdd'>1764939916</span></code></div>
     * @see CBORObject#getEpochTime()
     * @param instant Time source object.
     * @param subsecond <div style='margin-left:2em'>
     * If <code>subsecond</code> is <code>true</code>,
     * the milliseconds of <code>instant</code> will be
     * featured in the created time object.  Note: if the millisecond
     * part of <code>instant</code> is zero,
     * <code>subsecond</code> is considered to be <code>false</code>.
     * <div style='margin-top:0.5em'>If <code>subsecond</code> is
     * <code>false</code>, the millisecond part of <code>instant</code>
     * will not be used, but may after <i>rounding</i>,
     * add a second to the created time object.
     * Rounding is performed for milliseconds <code>&ge;500</code>.</div></div>
     * 
     * @return {@link CBORObject}
     * @throws CBORException
     */
    public static CBORObject createEpochTime(Instant instant, boolean subsecond) {
        long instantMillis = instant.toEpochMilli();
        if (instantMillis < 0 || instantMillis > MAX_INSTANT_IN_MILLIS) {
            epochOutOfRange((double)instantMillis / 1000);
        }
        subsecond = millisZeroCheck(instantMillis, subsecond);
        instantMillis = timeRound(instantMillis, subsecond);
        return subsecond ? new CBORFloat((double)instantMillis / 1000) 
                                    : 
                           new CBORInt(instantMillis / 1000);
    }

    /**
     * Concatenate a set of byte-arrays.
     * @param listOfArrays Sort of self-explanatory.
     * @return <code>byte[]</code>
     */
    public static byte[] concatByteArrays(byte[]...listOfArrays) {
        int totalLength = 0;
        for (byte[] array : listOfArrays) {
            totalLength += array.length;
        }
        byte[] result = new byte[totalLength];
        int currentIndex = 0;
        for (byte[] array : listOfArrays) {
            System.arraycopy(array, 0, result, currentIndex, array.length);
            currentIndex += array.length;
        }
        return result;
    }

    /**
     * Convert <code>long</code> to <code>byte[]</code>.
     * @param value Value to be converted.
     * @return <code>byte[]</code>
     */
    public static byte[] unsignedLongToByteArray(long value) {
        long temp = value;
        int length = 0;
        do {
            length++;
        } while ((temp >>>= 8) != 0);
        byte[] result = new byte[length];
        while (--length >= 0) {
            result[length] = (byte)value;
            value >>>= 8;
        }
        return result;
    }

    static void epochOutOfRange(double epochSeconds) {
        cborError(STDERR_EPOCH_OUT_OF_RANGE + Float64Stringifier.encode(epochSeconds, true));
    }

    static long instantDateTimeToMillisCheck(OffsetDateTime offsetDateTime) {
        long dateTimeMillis = offsetDateTime.toInstant().toEpochMilli();
        if (dateTimeMillis < 0 || dateTimeMillis > MAX_INSTANT_IN_MILLIS) {
            cborError(STDERR_DATETIME_OUT_OF_RANGE + offsetDateTime.toString());
        }
        return dateTimeMillis;
    }

    static boolean millisZeroCheck(long instantMillis, boolean subsecond) {
        return instantMillis % 1000 == 0 ? false : subsecond;
    }

    static long timeRound(long instantMillis, boolean subsecond) {
        if (!subsecond) {
            // Optionally round seconds, set millisecond to zero. 
            long reminder = instantMillis % 1000;
            if (reminder >= 500) {
                instantMillis += 1000;
            }
            instantMillis -= reminder;
        }
        return instantMillis;
    }

    static final String STDERR_EPOCH_OUT_OF_RANGE =
            "Epoch out of range: ";

    static final String STDERR_DATETIME_OUT_OF_RANGE =
            "DateTime out of range: ";
}
