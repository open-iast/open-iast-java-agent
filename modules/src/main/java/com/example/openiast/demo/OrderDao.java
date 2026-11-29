package com.example.openiast.demo;

/**
 * A stand-in for an order data-access object: it fetches an order by id. This is the object access an
 * IDOR rule names. Whether it is a vulnerability depends on whether this request checked ownership
 * first — the demo's {@code /order-checked} calls the authorizer, {@code /order} does not.
 */
public final class OrderDao {

  private OrderDao() {}

  public static String findById(String id) {
    // A direct object access by the id the caller passed.
    return "order#" + id + " belongs to someone";
  }
}
