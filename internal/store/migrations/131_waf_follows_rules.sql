-- NULL: the account follows its server. The firewall blocks while the OWASP rules are on there.
-- Until now 0 was only the default, so nobody can tell it from a choice: those accounts follow too.
ALTER TABLE accounts MODIFY waf_enabled TINYINT(1) NULL DEFAULT NULL;
UPDATE accounts SET waf_enabled=NULL,waf_mode='on' WHERE waf_enabled=0;
INSERT INTO jobs(type,status,payload)
  SELECT 'site.apply','queued',CONCAT('{"siteId":',s.id,'}') FROM sites s JOIN accounts a ON a.id=s.account_id
  WHERE a.waf_enabled IS NULL AND s.status NOT IN ('suspended','terminated') AND a.status='active';
