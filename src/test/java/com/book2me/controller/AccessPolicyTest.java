package com.book2me.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.book2me.controller.AccessPolicy.Identity;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AccessPolicyTest {
    private static final Identity CUSTOMER = new Identity("customer", "C001");
    private static final Identity STAFF = new Identity("staff", "S001");
    private static final Identity ADMIN = new Identity("admin", "A001");
    private final AccessPolicy policy = new AccessPolicy(
            Map.of("B001", "C001", "B002", "C002", "B003", "C001")::get,
            Map.of("B001", "pending_payment", "B002", "pending_payment", "B003", "verified")::get,
            Map.of("INV001", "C001", "INV002", "C002")::get);

    private void expect(int status, Identity user, String method, String path, Map<String, Object> in) {
        int actual = 200;
        try { policy.check(user, method, path, in); }
        catch (ApiHandler.HttpError error) { actual = error.status; }
        assertEquals(status, actual, method + " " + path);
    }

    private void expect(int status, Identity user, String method, String path) {
        expect(status, user, method, path, Map.of());
    }

    @Test
    void visitorsReachOnlyThePublicPages() {
        expect(200, null, "POST", "/api/auth/login");
        expect(200, null, "GET", "/api/assets/all");
        expect(200, null, "GET", "/api/feedback/all");
        expect(401, null, "GET", "/api/bookings/all");
        expect(401, null, "GET", "/api/staff/all");
        expect(401, null, "DELETE", "/api/staff/S001");
        expect(401, null, "GET", "/api/bookings/customer/C001");
    }

    @Test
    void customersReachOnlyTheirOwnRecords() {
        for (String group : new String[] {"bookings", "payments", "invoices"}) {
            expect(200, CUSTOMER, "GET", "/api/" + group + "/customer/C001");
            expect(403, CUSTOMER, "GET", "/api/" + group + "/customer/C002");
            expect(403, CUSTOMER, "GET", "/api/" + group + "/C002");
            expect(403, CUSTOMER, "GET", "/api/" + group + "/all");
        }
        expect(200, CUSTOMER, "GET", "/api/invoices/INV001/download");
        expect(403, CUSTOMER, "GET", "/api/invoices/INV002/download");
        expect(200, CUSTOMER, "PATCH", "/api/customer/C001");
        expect(403, CUSTOMER, "PATCH", "/api/customer/C002");
        expect(200, CUSTOMER, "POST", "/api/bookings/create", Map.of("custID", "C001"));
        expect(403, CUSTOMER, "POST", "/api/bookings/create", Map.of("custID", "C002"));
        expect(200, CUSTOMER, "POST", "/api/payments/create", Map.of("bookID", "B001"));
        expect(403, CUSTOMER, "POST", "/api/payments/create", Map.of("bookID", "B002"));
        expect(200, CUSTOMER, "POST", "/api/feedback/submit", Map.of("bookID", " b001 "));
        expect(403, CUSTOMER, "POST", "/api/feedback/submit", Map.of("bookID", "B002"));
        expect(200, CUSTOMER, "POST", "/api/bookings/B001/cancel", Map.of("custID", "C001"));
        expect(403, CUSTOMER, "POST", "/api/bookings/B002/cancel", Map.of("custID", "C002"));
        expect(403, CUSTOMER, "GET", "/api/staff/all");
    }

    @Test
    void customersMayOnlyTimeOutTheirOwnUnpaidBooking() {
        Map<String, Object> timeout = Map.of("status", "cancelled", "cancellationReason", "timeout");
        expect(200, CUSTOMER, "PATCH", "/api/bookings/B001/status", timeout);
        expect(403, CUSTOMER, "PATCH", "/api/bookings/B002/status", timeout);
        expect(403, CUSTOMER, "PATCH", "/api/bookings/B003/status", timeout);
        expect(403, CUSTOMER, "PATCH", "/api/bookings/B001/status", Map.of("status", "verified"));
    }

    @Test
    void staffReachOnlyTheirOwnRecords() {
        for (String group : new String[] {"attendance", "leave", "schedule"}) {
            expect(200, STAFF, "GET", "/api/" + group + "/staff/S001");
            expect(403, STAFF, "GET", "/api/" + group + "/staff/S002");
            expect(403, STAFF, "GET", "/api/" + group + "/all");
        }
        expect(200, STAFF, "POST", "/api/attendance/clock", Map.of("staffID", "S001"));
        expect(403, STAFF, "POST", "/api/attendance/clock", Map.of("staffID", "S002"));
        expect(200, STAFF, "POST", "/api/leave/apply", Map.of("staffID", "S001"));
        expect(403, STAFF, "PATCH", "/api/leave/L001/approve", Map.of("status", "approved"));
        expect(403, STAFF, "DELETE", "/api/schedule/S001");
        expect(403, STAFF, "GET", "/api/bookings/all");
    }

    @Test
    void adminsReachEverythingAndUnknownRolesNothing() {
        expect(200, ADMIN, "GET", "/api/staff/all");
        expect(200, ADMIN, "DELETE", "/api/schedule/SCH001");
        expect(403, new Identity("other", "X"), "GET", "/api/bookings/customer/X");
        expect(403, new Identity("customer", null), "GET", "/api/bookings/customer/C001");
    }
}
