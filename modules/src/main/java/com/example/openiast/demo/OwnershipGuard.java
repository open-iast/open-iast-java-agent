package com.example.openiast.demo;

/** A stand-in for the application's ownership/permission check an AUTHORIZER rule names. */
public final class OwnershipGuard {

  private OwnershipGuard() {}

  /** Checks that the current caller may access order {@code id}; throws when it may not. */
  public static void checkOwner(String id) {
    // In a real app this would compare the order's owner to the session user and throw on mismatch.
    if (id == null) {
      throw new IllegalArgumentException("no id");
    }
  }
}
