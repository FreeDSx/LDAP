<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRule;
use FreeDSx\Ldap\Server\SearchLimit\SearchLimitRules;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;

/**
 * The lookthrough and paging caps a search runs under.
 */
final class SearchLimitOptionGroup implements ServerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'max-search-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'Maximum entries examined per search before adminLimitExceeded (0 = no limit)',
                '5000',
            )
            ->addOption(
                'max-search-paged-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'Lookthrough cap for paged searches (0 = fall back to the regular lookthrough)',
                '0',
            )
            ->addOption(
                'max-paging-sessions',
                null,
                InputOption::VALUE_REQUIRED,
                'Unfinished paged searches a connection may hold before the least recent is discarded (0 = no cap)',
                '25',
            )
            ->addOption(
                'authenticated-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'When > 0, a per-identity rule giving authenticated identities this lookthrough',
                '0',
            );
    }

    public function apply(
        InputInterface $input,
        ServerOptions $options,
    ): void {
        $limits = $options->getSearchLimitsConfig()
            ->setMaxSearchLookthrough($this->getCountOption(
                $input,
                'max-search-lookthrough',
            ))
            ->setMaxSearchPagedLookthrough($this->getCountOption(
                $input,
                'max-search-paged-lookthrough',
            ))
            ->setMaxPagingSessions($this->getCountOption(
                $input,
                'max-paging-sessions',
            ));

        $authenticatedLookthrough = $this->getCountOption(
            $input,
            'authenticated-lookthrough',
        );
        if ($authenticatedLookthrough === 0) {
            return;
        }

        $limits->setSearchLimitRules((new SearchLimitRules())->withRules(
            SearchLimitRule::for(
                Subject::authenticated(),
                new SearchLimits(maxSearchLookthrough: $authenticatedLookthrough),
            ),
        ));
    }
}
