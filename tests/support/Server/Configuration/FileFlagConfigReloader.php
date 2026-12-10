<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Support\FreeDSx\Ldap\Server\Configuration;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\Backend\Auth\ManagerIdentity;
use FreeDSx\Ldap\Server\Configuration\ConfigReloaderInterface;
use FreeDSx\Ldap\ServerOptions;
use RuntimeException;

/**
 * Reloads from a flag file: "reloaded" advertises an altServer, "deny-sn" withholds sn, and "invalid" fails.
 *
 * "deny-sn-parent-only" withholds sn in the process that built the reloader and fails in any process forked from it.
 * "unstartable" advertises the altServer alongside a manager password no bind could verify.
 * "reloaded-except:<pid>" advertises the altServer in every process but the one with that pid, where it fails.
 */
final readonly class FileFlagConfigReloader implements ConfigReloaderInterface
{
    /**
     * The Root DSE altServer a reloaded configuration advertises, a setting the directory never stores.
     */
    public const ALT_SERVER = 'ldap://reloaded.example.com';

    private const EXCEPT_PREFIX = 'reloaded-except:';

    private int $ownerPid;

    public function __construct(private string $flagFile)
    {
        $this->ownerPid = (int) getmypid();
    }

    public function reload(ServerOptions $current): ServerOptions
    {
        $flag = is_file($this->flagFile)
            ? trim((string) file_get_contents($this->flagFile))
            : '';
        if (str_starts_with($flag, self::EXCEPT_PREFIX)) {
            $flag = (int) substr(
                $flag,
                strlen(self::EXCEPT_PREFIX),
            ) === getmypid()
                ? 'invalid'
                : 'reloaded';
        }

        if ($flag === 'invalid' || ($flag === 'deny-sn-parent-only' && getmypid() !== $this->ownerPid)) {
            throw new RuntimeException('The configuration flag file is invalid.');
        }

        fwrite(STDOUT, 'configuration reloaded...' . PHP_EOL);
        $altServer = $flag === 'reloaded' || $flag === 'unstartable'
            ? self::ALT_SERVER
            : null;
        $reloaded = (clone $current)->setDseAltServer($altServer);

        if ($flag === 'unstartable') {
            return $reloaded->setManager(new ManagerIdentity(
                new Dn('cn=manager'),
                '{PBKDF2-SHA512}10000$c2FsdA$aGFzaA',
            ));
        }

        if ($flag !== 'deny-sn' && $flag !== 'deny-sn-parent-only') {
            return $reloaded;
        }

        return $reloaded->setAclRules($current->getAclRules()->prependAttributeRules(
            AttributeRule::deny(
                Subject::anyone(),
                new AnyTargetMatcher(),
                'sn',
            )->forRead(),
        ));
    }
}
