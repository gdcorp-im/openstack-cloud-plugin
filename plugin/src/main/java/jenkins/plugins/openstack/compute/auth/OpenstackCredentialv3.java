package jenkins.plugins.openstack.compute.auth;

import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsMatchers;
import com.cloudbees.plugins.credentials.CredentialsNameProvider;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.NameWith;
import com.cloudbees.plugins.credentials.common.PasswordCredentials;
import com.cloudbees.plugins.credentials.common.StandardCredentials;
import com.cloudbees.plugins.credentials.common.StandardListBoxModel;
import com.cloudbees.plugins.credentials.common.StandardUsernamePasswordCredentials;
import com.cloudbees.plugins.credentials.domains.DomainRequirement;
import com.datapipe.jenkins.vault.credentials.common.VaultStringCredentialImpl;
import hudson.Extension;
import hudson.Util;
import hudson.model.Item;
import hudson.model.ItemGroup;
import hudson.security.ACL;
import hudson.util.FormValidation;
import hudson.util.Secret;
import org.kohsuke.stapler.AncestorInPath;
import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.annotation.CheckForNull;
import javax.annotation.Nonnull;
import jenkins.model.Jenkins;
import org.jenkinsci.Symbol;
import org.kohsuke.stapler.DataBoundConstructor;
import org.kohsuke.stapler.DataBoundSetter;
import org.kohsuke.stapler.QueryParameter;
import org.openstack4j.api.client.IOSClientBuilder;
import org.openstack4j.model.common.Identifier;
import org.openstack4j.openstack.OSFactory;

@NameWith(value = OpenstackCredentialv3.NameProvider.class)
public class OpenstackCredentialv3 extends AbstractOpenstackCredential
        implements StandardUsernamePasswordCredentials, PasswordCredentials {

    private static final Logger LOGGER = Logger.getLogger(OpenstackCredentialv3.class.getName());
    private static final long serialVersionUID = -1868447356467542586L;

    private final String username;
    private final String userDomain;
    private final String projectName;
    private final String projectDomain;
    private final @CheckForNull Secret password;
    
    // Vault configuration fields
    private @CheckForNull String vaultCredentialId;
    private @CheckForNull String vaultSecretPath;
    private @CheckForNull String vaultSecretKey;

    @DataBoundConstructor
    @SuppressWarnings("unused")
    public OpenstackCredentialv3(
            @CheckForNull CredentialsScope scope,
            @CheckForNull String id,
            @CheckForNull String description,
            @Nonnull String userName,
            @Nonnull String userDomain,
            @Nonnull String projectName,
            @Nonnull String projectDomain,
            @CheckForNull String password) {
        this(scope, id, description, userName, userDomain, projectName, projectDomain, 
                password != null ? Secret.fromString(password) : null);
    }

    @SuppressWarnings("unused")
    public OpenstackCredentialv3(
            @CheckForNull CredentialsScope scope,
            @CheckForNull String id,
            @CheckForNull String description,
            @Nonnull String userName,
            @Nonnull String userDomain,
            @Nonnull String projectName,
            @Nonnull String projectDomain,
            @CheckForNull Secret password) {
        super(scope, id, description);
        this.username = userName;
        this.userDomain = userDomain;
        this.projectName = projectName;
        this.projectDomain = projectDomain;
        this.password = password;
    }

    @Nonnull
    @Override
    public Secret getPassword() {
        // If Vault is configured, retrieve password from Vault
        if (vaultCredentialId != null && !vaultCredentialId.isEmpty()) {
            try {
                return retrievePasswordFromVault();
            } catch (Exception e) {
                LOGGER.log(Level.SEVERE, "Failed to retrieve password from Vault for credential " + getId(), e);
                throw new RuntimeException("Failed to retrieve password from Vault: " + e.getMessage(), e);
            }
        }
        
        // Otherwise, use stored password
        if (password == null) {
            throw new IllegalStateException("Password is not configured. Either provide a password or configure Vault.");
        }
        return password;
    }
    
    /**
     * Retrieves the password from HashiCorp Vault using the configured AppRole credential.
     */
    @Nonnull
    private Secret retrievePasswordFromVault() throws Exception {
        if (vaultSecretPath == null || vaultSecretPath.isEmpty()) {
            throw new IllegalStateException("Vault secret path is not configured");
        }
        if (vaultSecretKey == null || vaultSecretKey.isEmpty()) {
            throw new IllegalStateException("Vault secret key is not configured");
        }

        try {
            @SuppressWarnings("unchecked")
            ItemGroup<Item> context = (ItemGroup<Item>) (ItemGroup<?>) Jenkins.get();
            String secretValue = VaultHelper.getVaultSecretKey(vaultSecretPath, vaultSecretKey, "", "", 1,
                    vaultCredentialId, context);
            return Secret.fromString(secretValue);
        } catch (Exception e) {
            LOGGER.log(Level.SEVERE, "Failed to retrieve password from Vault for credential " + getId(), e);
            throw new RuntimeException("Failed to retrieve password from Vault: " + e.getMessage(), e);
        }
    }

    @Override
    public @Nonnull IOSClientBuilder.V3 getBuilder(String endPointUrl) {

        Identifier projectDomainIdentifier = Identifier.byName(projectDomain);
        Identifier projectNameIdentifier = Identifier.byName(projectName);
        Identifier userDomainIdentifier = Identifier.byName(userDomain);

        return OSFactory.builderV3()
                .endpoint(endPointUrl)
                .credentials(username, getPassword().getPlainText(), userDomainIdentifier)
                .scopeToProject(projectNameIdentifier, projectDomainIdentifier);
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder("OpenstackCredentialv3{username='")
                .append(username).append('\'').append(", userDomain='")
                .append(userDomain).append('\'').append(", projectName='")
                .append(projectName).append('\'').append(", projectDomain='")
                .append(projectDomain).append('\'');
        if (vaultCredentialId != null) {
            sb.append(", vaultCredentialId='").append(
                    vaultCredentialId)
                    .append('\'').append(", vaultSecretPath='").append(vaultSecretPath)
                    .append('\'').append(", vaultSecretKey='").append(vaultSecretKey).append('\'');
        }
        sb.append('}');
        return sb.toString();
    }

    public @Nonnull String getUsername() {
        return username;
    }

    // Jelly only
    public @Nonnull String getUserName() {
        return username;
    }

    public String getUserDomain() {
        return userDomain;
    }

    public String getProjectName() {
        return projectName;
    }

    public String getProjectDomain() {
        return projectDomain;
    }
    
    @CheckForNull
    public String getVaultCredentialId() {
        return vaultCredentialId;
    }
    
    @DataBoundSetter
    @SuppressWarnings("unused")
    public void setVaultCredentialId(@CheckForNull String vaultCredentialId) {
        this.vaultCredentialId = Util.fixEmptyAndTrim(vaultCredentialId);
    }
    
    @CheckForNull
    public String getVaultSecretPath() {
        return vaultSecretPath;
    }
    
    @DataBoundSetter
    @SuppressWarnings("unused")
    public void setVaultSecretPath(@CheckForNull String vaultSecretPath) {
        this.vaultSecretPath = Util.fixEmptyAndTrim(vaultSecretPath);
    }
    
    @CheckForNull
    public String getVaultSecretKey() {
        return vaultSecretKey;
    }
    
    @DataBoundSetter
    @SuppressWarnings("unused")
    public void setVaultSecretKey(@CheckForNull String vaultSecretKey) {
        this.vaultSecretKey = Util.fixEmptyAndTrim(vaultSecretKey);
    }

    @SuppressWarnings("unused")
    public static class NameProvider extends CredentialsNameProvider<OpenstackCredentialv3> {

        /**
         * {@inheritDoc}
         */
        @Nonnull
        @Override
        public String getName(@Nonnull OpenstackCredentialv3 c) {
            String description = Util.fixEmptyAndTrim(c.getDescription());
            return c.getProjectDomain() + ":"
                    + c.getProjectName() + ":"
                    + c.getUserDomain() + ":"
                    + c.getUsername() + "/******"
                    + (description != null ? " (" + description + ")" : "");
        }
    }

    /**
     * {@inheritDoc}
     */
    @Extension(ordinal = 1)
    @Symbol("openstackV3")
    public static class DescriptorImpl extends BaseStandardCredentialsDescriptor {

        /**
         * {@inheritDoc}
         */
        @Override
        public @Nonnull String getDisplayName() {
            return "OpenStack auth v3";
        }
        
        /**
         * Populates the dropdown with available Vault credentials.
         */
        @SuppressWarnings("unused")
        public StandardListBoxModel doFillVaultCredentialIdItems() {
            Jenkins jenkins = Jenkins.get();
            jenkins.checkPermission(Jenkins.ADMINISTER);
            
            StandardListBoxModel model = new StandardListBoxModel();
            
            // Look for Vault credentials by checking if they implement
            // a known interface or have a specific ID pattern
            // Note: Since we can't use reflection, we'll rely on CredentialsMatchers
            // to find credentials. The actual Vault credential type filtering would
            // need to be done based on the Vault plugin's credential interface.
            List<StandardCredentials> allCredentials = CredentialsProvider.lookupCredentialsInItemGroup(
                    StandardCredentials.class,
                    jenkins,
                    ACL.SYSTEM2,
                    Collections.<DomainRequirement>emptyList());
            
            // Add all credentials - user will need to select the correct Vault credential
            // This is a limitation of not using reflection, but it's safer and more maintainable
            for (StandardCredentials cred : allCredentials) {
                String id = cred.getId();
                String description = cred.getDescription();
                String displayName = description != null && !description.isEmpty() 
                    ? description + " (" + id + ")" 
                    : id;
                model.add(displayName, id);
            }
            
            model.includeEmptyValue();
            return model;
        }
        
        /**
         * Validates the Vault secret path.
         */
        @SuppressWarnings("unused")
        public FormValidation doCheckVaultSecretPath(@QueryParameter String value) {
            if (Util.fixEmptyAndTrim(value) == null) {
                return FormValidation.ok(); // Optional field
            }
            // if (!value.startsWith("secret/")) {
            //     return FormValidation.warning("Vault secret paths typically start with 'secret/'");
            // }
            return FormValidation.ok();
        }
        
        /**
         * Validates the Vault secret key.
         */
        @SuppressWarnings("unused")
        public FormValidation doCheckVaultSecretKey(@QueryParameter String value) {
            if (Util.fixEmptyAndTrim(value) == null) {
                return FormValidation.ok(); // Optional field
            }
            return FormValidation.ok();
        }
        
        /**
         * Tests the Vault connection and retrieves the secret to validate the configuration.
         */
        @SuppressWarnings("unused")
        public FormValidation doTestConnection(
                @QueryParameter("vaultCredentialId") String vaultCredentialId,
                @QueryParameter("vaultSecretPath") String vaultSecretPath,
                @QueryParameter("vaultSecretKey") String vaultSecretKey) {
            
            Jenkins.get().checkPermission(Jenkins.ADMINISTER);
            
            if (Util.fixEmptyAndTrim(vaultCredentialId) == null) {
                return FormValidation.error("Vault Credential is required");
            }
            
            if (Util.fixEmptyAndTrim(vaultSecretPath) == null) {
                return FormValidation.error("Vault Secret Path is required");
            }
            
            if (Util.fixEmptyAndTrim(vaultSecretKey) == null) {
                return FormValidation.error("Vault Secret Key is required");
            }
            
            // Validate the path format
            // if (!vaultSecretPath.startsWith("secret/")) {
            //     return FormValidation.warning("Vault secret paths typically start with 'secret/'");
            // }
            
            // Test the Vault connection by creating a temporary VaultStringCredential
            // This uses the Vault plugin's public API to actually retrieve the secret
            try {
                @SuppressWarnings("unchecked")
                ItemGroup<Item> context = (ItemGroup<Item>) (ItemGroup<?>) Jenkins.get();
                String secretValue = VaultHelper.getVaultSecretKey(vaultSecretPath, vaultSecretKey, "", "", 1, vaultCredentialId, context);
                if (secretValue == null) {
                    return FormValidation.error("Secret key '" + vaultSecretKey + "' not found in path '" + vaultSecretPath + "'");
                }
                String secretString = secretValue.toString();
                if (secretString == null || secretString.isEmpty()) {
                    return FormValidation.warning("Secret retrieved but value is empty for key '" + vaultSecretKey + "'");
                }
                return FormValidation.ok("Vault configuration validated. Credential '" + vaultCredentialId + 
                        "' found. Path: '" + vaultSecretPath + "', Key: '" + vaultSecretKey + 
                        "'. Secret will be retrieved when password is needed.");
            } catch (Exception e) {
                LOGGER.log(Level.WARNING, "Failed to validate Vault configuration", e);
                return FormValidation.error("Failed to validate Vault configuration: " + e.getMessage());
            }
        }
    }
}
