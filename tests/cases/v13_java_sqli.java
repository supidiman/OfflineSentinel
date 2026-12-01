import java.sql.*;
import javax.servlet.http.*;

public class UserServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws java.io.IOException {
        String id = req.getParameter("id");
        try (Connection c = DriverManager.getConnection(DB_URL)) {
            Statement st = c.createStatement();
            ResultSet rs = st.executeQuery("SELECT name, email FROM users WHERE id = " + id);
            while (rs.next()) resp.getWriter().println(rs.getString("name"));
        } catch (SQLException e) { resp.sendError(500); }
    }
}
