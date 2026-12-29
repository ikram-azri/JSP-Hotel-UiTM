package com.book2me.controller;

import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.UnaryOperator;

/** Decides whether the logged-in user may make an API request. Anything not listed here is for admins only. */
public final class AccessPolicy {
    /** The logged-in user: role is customer, staff or admin; profileId is their custID, staffID or adminID. */
    public record Identity(String role, String profileId) implements java.io.Serializable {}

    private static final Set<String> PUBLIC = Set.of(
            "POST /api/auth/login", "POST /api/auth/register", "GET /api/assets/all",
            "GET /api/bookings/check-availability", "GET /api/feedback/all", "POST /api/tickets/create");

    private final UnaryOperator<String> bookingOwner;
    private final UnaryOperator<String> bookingStatus;
    private final UnaryOperator<String> invoiceOwner;

    public AccessPolicy(ApiHandler api) {
        this(id -> api.bookingField(id, "custID"), id -> api.bookingField(id, "bookStatus"), api::invoiceOwner);
    }

    /** Each function maps a booking or invoice ID to the requested value, or null when it does not exist. */
    AccessPolicy(UnaryOperator<String> bookingOwner, UnaryOperator<String> bookingStatus,
            UnaryOperator<String> invoiceOwner) {
        this.bookingOwner = bookingOwner;
        this.bookingStatus = bookingStatus;
        this.invoiceOwner = invoiceOwner;
    }

    /** Throws HttpError 401 or 403 when the request is not allowed. */
    public void check(Identity user, String method, String path, Map<String, Object> in) {
        if (PUBLIC.contains(method + " " + path)) return;
        if (user == null) throw new ApiHandler.HttpError(401, "Please log in to continue");
        if ("admin".equals(user.role())) return;
        String[] parts = path.split("/");
        boolean allowed = user.profileId() != null && parts.length >= 4
                && ("customer".equals(user.role()) ? customerMay(user.profileId(), method, path, parts, in)
                : "staff".equals(user.role()) && staffMay(user.profileId(), method, path, parts, in));
        if (!allowed) throw new ApiHandler.HttpError(403, "You do not have permission to do this");
    }

    private boolean customerMay(String id, String method, String path, String[] parts, Map<String, Object> in) {
        switch (method + " " + path) {
            case "POST /api/bookings/create": return id.equals(in.get("custID"));
            case "POST /api/payments/create": return ownsBooking(id, in.get("bookID"));
            case "POST /api/feedback/submit":
                return ownsBooking(id, String.valueOf(in.get("bookID")).trim().toUpperCase(Locale.ROOT));
            default: break;
        }
        String group = parts[2];
        if (method.equals("PATCH") && group.equals("customer") && parts.length == 4) return id.equals(parts[3]);
        if (method.equals("GET") && Set.of("bookings", "payments", "invoices").contains(group)) {
            if (isOwnList(id, "customer", parts)) return true;
            return group.equals("invoices") && parts.length == 5 && parts[4].equals("download")
                    && id.equals(invoiceOwner.apply(parts[3]));
        }
        if (group.equals("bookings") && parts.length == 5) {
            if (method.equals("POST") && parts[4].equals("cancel"))
                return id.equals(in.get("custID")) && ownsBooking(id, parts[3]);
            // The page releases an unpaid booking when its five-minute payment hold runs out.
            if (method.equals("PATCH") && parts[4].equals("status"))
                return "cancelled".equals(in.get("status")) && "timeout".equals(in.get("cancellationReason"))
                        && ownsBooking(id, parts[3])
                        && Set.of("pending_payment", "cancelled").contains(String.valueOf(bookingStatus.apply(parts[3])));
        }
        return false;
    }

    private static boolean staffMay(String id, String method, String path, String[] parts, Map<String, Object> in) {
        if (path.equals("/api/attendance/clock") || path.equals("/api/leave/apply"))
            return method.equals("POST") && id.equals(in.get("staffID"));
        return method.equals("GET") && Set.of("attendance", "leave", "schedule").contains(parts[2])
                && isOwnList(id, "staff", parts);
    }

    /** Matches /api/{group}/{id} and /api/{group}/{kind}/{id}. */
    private static boolean isOwnList(String id, String kind, String[] parts) {
        return parts.length == 4 ? id.equals(parts[3])
                : parts.length == 5 && parts[3].equals(kind) && id.equals(parts[4]);
    }

    private boolean ownsBooking(String id, Object bookingId) {
        return bookingId != null && Objects.equals(id, bookingOwner.apply(String.valueOf(bookingId)));
    }
}
