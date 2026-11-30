package com.example.openiast.demo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * A file read whose path is built from attacker text, on purpose. The {@code path-traversal} rule
 * names {@link #read}, and the product's value-level check only fires when the taint reaches the
 * end of the path (the attacker controls the suffix, where {@code ../} does its work).
 */
public final class FileReaderBean {

  private static final String BASE = System.getProperty("java.io.tmpdir");

  private FileReaderBean() {}

  public static String read(String name) {
    Path path = Paths.get(BASE, name);
    try {
      return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
    } catch (IOException e) {
      return "read failed: " + e.getMessage();
    }
  }
}
