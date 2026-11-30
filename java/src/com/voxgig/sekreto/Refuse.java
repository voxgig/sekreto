package com.voxgig.sekreto;

/**
 * Asked before each HTTP request a plugin sends, with the method and the
 * full URL. Null lets the request go; an exception refuses it, and is
 * thrown as it is before anything is opened.
 */
@FunctionalInterface
public interface Refuse {
  RuntimeException refuse(String method, String url);
}
