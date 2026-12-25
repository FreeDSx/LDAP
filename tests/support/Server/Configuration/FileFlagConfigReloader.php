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

use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\MatchingRuleOid;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\AnyTargetMatcher;
use FreeDSx\Ldap\Server\Backend\Auth\NameResolver\AttributeSearchBindNameResolver;
use FreeDSx\Ldap\Server\Configuration\ConfigReloaderInterface;
use FreeDSx\Ldap\ServerOptions;
use RuntimeException;
use Tests\Support\FreeDSx\Ldap\Schema\FixedSchemaSource;

/**
 * Reloads into the configuration a flag file names, for tests that drive a reload over SIGHUP.
 */
final readonly class FileFlagConfigReloader implements ConfigReloaderInterface
{
    /**
     * The Root DSE altServer a reloaded configuration advertises, a setting the directory never stores.
     */
    public const ALT_SERVER = 'ldap://reloaded.example.com';

    public const ADDED_ATTRIBUTE = 'reloadedLabel';

    private const ADDED_ATTRIBUTE_OID = '1.3.6.1.4.1.99999.13.1';

    private const EXCEPT_PREFIX = 'reloaded-except:';

    private const RELOADED_SERVER_MEMORY = 1_073_741_824;

    private int $ownerPid;

    public function __construct(private string $flagFile)
    {
        $this->ownerPid = (int) getmypid();
    }

    /**
     * The Root DSE altServer naming the maximum search size a reload was handed.
     */
    public static function altServerFor(int $maxSearchSize): string
    {
        return sprintf(
            'ldap://search-size-%d.example.com',
            $maxSearchSize,
        );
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
        $altServer = in_array(
            $flag,
            ['reloaded', 'unstartable', 'add-attribute', 'bind-by-mail'],
            true,
        )
            ? self::ALT_SERVER
            : null;
        $reloaded = (clone $current)->setDseAltServer($altServer);

        if ($flag === 'unstartable') {
            $reloaded->getInitialSettings()
                ->setManagerPassword('{PBKDF2-SHA512}10000$c2FsdA$aGFzaA');

            return $reloaded;
        }

        if ($flag === 'add-attribute') {
            $reloaded->getSchemaConfig()->addSource(FixedSchemaSource::withAttributeTypes(new AttributeType(
                self::ADDED_ATTRIBUTE_OID,
                [self::ADDED_ATTRIBUTE],
                equalityOid: MatchingRuleOid::OID_CASE_IGNORE_MATCH,
                syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
            )));

            return $reloaded;
        }

        if ($flag === 'advertise-search-size') {
            return $reloaded->setDseAltServer(self::altServerFor(
                $current->getInitialSettings()->getSearchLimits()->getMaxSearchSize(),
            ));
        }

        if ($flag === 'more-server-memory') {
            return $reloaded->setRunnerConfig(
                (clone $current->getRunnerConfig())->setMemoryLimit(self::RELOADED_SERVER_MEMORY),
            );
        }

        if ($flag === 'bind-by-mail') {
            return $reloaded->setIdentityResolver(new AttributeSearchBindNameResolver(
                '',
                'mail',
            ));
        }

        if ($flag !== 'deny-sn' && $flag !== 'deny-sn-parent-only') {
            return $reloaded;
        }

        return $reloaded->setAclRules($current->getAclRules()->prepend(
            AttributeRule::deny(
                Subject::anyone(),
                new AnyTargetMatcher(),
                'sn',
            )->forRead(),
        ));
    }
}
