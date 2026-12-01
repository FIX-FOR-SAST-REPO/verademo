package com.veracode.verademo.commands;

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Objects;

import org.apache.log4j.LogManager;
import org.apache.log4j.Logger;

public class RemoveAccountCommand implements BlabberCommand {
	private static final Logger logger = LogManager.getLogger("VeraDemo:RemoveAccountCommand");

	private Connection connect;

	public RemoveAccountCommand(Connection connect, String username) {
		super();
		this.connect = connect;
	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see com.veracode.verademo.commands.Command#execute()
	 */
	@Override
	public void execute(String blabberUsername) {
		String sqlQuery = "DELETE FROM listeners WHERE blabber=? OR listener=?;";
		logger.info(sqlQuery);
		PreparedStatement action;
		try {
			action = connect.prepareStatement(sqlQuery);

			action.setString(1, blabberUsername);
			action.setString(2, blabberUsername);
			action.execute();

			/* START EXAMPLE VULNERABILITY */
			// Use try-with-resources to ensure Statement and ResultSet are properly closed
			try (Statement sqlStatement = connect.createStatement()) {
				// Fix CWE-89: Use PreparedStatement for parameterized query
				sqlQuery = "SELECT blab_name FROM users WHERE username = ?";
				try (PreparedStatement selectStmt = connect.prepareStatement(sqlQuery)) {
					selectStmt.setString(1, blabberUsername);
					// Fix CWE-117: Encode username for safe logging
					try {
						String safeUsername = URLEncoder.encode(Objects.toString(blabberUsername, ""), "UTF-8");
						logger.info("SELECT blab_name FROM users WHERE username = " + safeUsername);
					} catch (UnsupportedEncodingException e) {
						logger.info("SELECT blab_name FROM users WHERE username = [encoded]");
					}

					try (ResultSet result = selectStmt.executeQuery()) {
						result.next();
						String blabName = result.getString(1);
						String event = "Removed account for blabber " + blabName;

						// Fix CWE-89: Use PreparedStatement for INSERT
						sqlQuery = "INSERT INTO users_history (blabber, event) VALUES (?, ?)";
						try (PreparedStatement insertStmt = connect.prepareStatement(sqlQuery)) {
							insertStmt.setString(1, blabberUsername);
							insertStmt.setString(2, event);
							// Fix CWE-117: Encode values for safe logging
							try {
								String safeUsername2 = URLEncoder.encode(Objects.toString(blabberUsername, ""), "UTF-8");
								String safeEvent = URLEncoder.encode(Objects.toString(event, ""), "UTF-8");
								logger.info("INSERT INTO users_history (blabber, event) VALUES (" + safeUsername2 + ", " + safeEvent + ")");
							} catch (UnsupportedEncodingException e) {
								logger.info("INSERT INTO users_history (blabber, event) VALUES ([encoded], [encoded])");
							}
							insertStmt.execute();
						}

						// Fix CWE-89: Use PreparedStatement for DELETE
						sqlQuery = "DELETE FROM users WHERE username = ?";
						try (PreparedStatement deleteStmt = connect.prepareStatement(sqlQuery)) {
							deleteStmt.setString(1, blabberUsername);
							// Fix CWE-117: Encode username for safe logging
							try {
								String safeUsername3 = URLEncoder.encode(Objects.toString(blabberUsername, ""), "UTF-8");
								logger.info("DELETE FROM users WHERE username = " + safeUsername3);
							} catch (UnsupportedEncodingException e) {
								logger.info("DELETE FROM users WHERE username = [encoded]");
							}
							deleteStmt.execute();
						}
					}
				}
			}
			/* END EXAMPLE VULNERABILITY */

		} catch (SQLException e) {
			e.printStackTrace();
		}
	}
}
