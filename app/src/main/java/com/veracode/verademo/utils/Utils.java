package com.veracode.verademo.utils;

import java.util.Collection;

import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import org.springframework.http.HttpHeaders;

public class Utils {
	private static boolean isConnectionFromHttps() {
		return System.getenv("CONNECTION_FROM_HTTPS") != null && System.getenv("CONNECTION_FROM_HTTPS").equals("1");
	}

	private static String getVirtualHost() {
		return System.getenv("VIRTUAL_HOST");
	}

	public static String getSessionUserName(HttpServletRequest request, HttpServletResponse response) {
		String username = (String) request.getSession().getAttribute("username");
		upgradeCookieSecurityForHttpsIfRequired(response);
		
		return username;
	}

	public static void setSessionUserName(HttpServletRequest request, HttpServletResponse response, String value) {
		request.getSession().setAttribute("username", value);
		upgradeCookieSecurityForHttpsIfRequired(response);
	}

	private static void upgradeCookieSecurityForHttpsIfRequired(HttpServletResponse response) {
		if (!isConnectionFromHttps()) {
			return;
		}

		Collection<String> headers = response.getHeaders(HttpHeaders.SET_COOKIE);
		boolean firstHeader = true;
		for (String header : headers) {
			// there can be multiple Set-Cookie attributes
			if (firstHeader) {
				response.setHeader(HttpHeaders.SET_COOKIE, String.format("%s; SameSite=None; Secure;", header));
				firstHeader = false;
				continue;
			}
			response.addHeader(HttpHeaders.SET_COOKIE, String.format("%s; SameSite=None; Secure;", header));
		}
	}

	public static void setUsernameCookie(HttpServletResponse response, String value) {
		setCookie(response, "username", value);
	}

	public static void setCookie(HttpServletResponse response, String name, String value) {
		String sanitizedName = sanitizeCRLF(name);
		String sanitizedValue = sanitizeCRLF(value);
		response.addCookie(new Cookie(sanitizedName, sanitizedValue));
		upgradeCookieSecurityForHttpsIfRequired(response);
	}

	private static String sanitizeCRLF(String value) {
		if (value == null) {
			return null;
		}
		// Remove carriage return (CR), line feed (LF), and other control characters
		// to prevent HTTP response splitting attacks (CWE-113)
		// This removes \r (0x0D), \n (0x0A), and other potential header injection characters
		String sanitized = value.replaceAll("[\\r\\n]", "");
		// Also remove any remaining control characters that could be used for header injection
		sanitized = sanitized.replaceAll("[\\x00-\\x1F\\x7F]", "");
		return sanitized;
	}

	public static String redirect(String destination) {
		if (isConnectionFromHttps()) {
			return "redirect:https://" + getVirtualHost() + "/" + destination;
		}

		return "redirect:" + destination;
	}
}
