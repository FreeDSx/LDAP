<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Server\Command;

use FreeDSx\Ldap\Server\Config\Stored\Limit\SearchLimitRule;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Config\Stored\SearchLimitSettings;
use FreeDSx\Ldap\Server\SearchLimits;
use FreeDSx\Ldap\ServerOptions;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Tests\Support\FreeDSx\Ldap\ConsoleOptionsTrait;

/**
 * The size, lookthrough and paging caps a search runs under.
 */
final class SearchLimitOptionGroup implements ServerOptionGroupInterface
{
    use ConsoleOptionsTrait;

    /**
     * The limits each option defaults to when it is not given.
     */
    private function __construct(private readonly SearchLimitSettings $defaults) {}

    public static function libraryDefaults(): self
    {
        return new self(new SearchLimitSettings());
    }

    /**
     * No cap on how many entries a search returns or examines unless an option sets one.
     */
    public static function unlimited(): self
    {
        return new self(new SearchLimitSettings(
            maxSearchSize: 0,
            maxSearchLookthrough: 0,
        ));
    }

    public function define(Command $command): void
    {
        $command
            ->addOption(
                'max-search-size',
                null,
                InputOption::VALUE_REQUIRED,
                'Maximum entries returned per search (0 = no limit)',
                (string) $this->defaults->getMaxSearchSize(),
            )
            ->addOption(
                'max-search-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'Maximum entries examined per search before adminLimitExceeded (0 = no limit)',
                (string) $this->defaults->getMaxSearchLookthrough(),
            )
            ->addOption(
                'max-search-paged-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'Lookthrough cap for paged searches (0 = fall back to the regular lookthrough)',
                (string) $this->defaults->getMaxSearchPagedLookthrough(),
            )
            ->addOption(
                'max-search-vlv-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'Lookthrough cap for VLV searches (0 = fall back to the regular lookthrough)',
                (string) $this->defaults->getMaxSearchVlvLookthrough(),
            )
            ->addOption(
                'max-paging-sessions',
                null,
                InputOption::VALUE_REQUIRED,
                'Unfinished paged searches a connection may hold before the least recent is discarded (0 = no cap)',
                (string) $this->defaults->getMaxPagingSessions(),
            )
            ->addOption(
                'administrators-lookthrough',
                null,
                InputOption::VALUE_REQUIRED,
                'When > 0, a per-identity rule giving the administrators this lookthrough',
                '0',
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
        $options->getInitialSettings()->setSearchLimits(new SearchLimitSettings(
            maxSearchSize: $this->getCountOption(
                $input,
                'max-search-size',
            ),
            maxSearchLookthrough: $this->getCountOption(
                $input,
                'max-search-lookthrough',
            ),
            maxSearchPagedLookthrough: $this->getCountOption(
                $input,
                'max-search-paged-lookthrough',
            ),
            maxSearchVlvLookthrough: $this->getCountOption(
                $input,
                'max-search-vlv-lookthrough',
            ),
            maxPagingSessions: $this->getCountOption(
                $input,
                'max-paging-sessions',
            ),
            rules: [
                ...$this->lookthroughRule(
                    $input,
                    'administrators-lookthrough',
                    order: 10,
                    subject: RuleSubject::administrators(),
                ),
                ...$this->lookthroughRule(
                    $input,
                    'authenticated-lookthrough',
                    order: 20,
                    subject: RuleSubject::authenticated(),
                ),
            ],
        ));
    }

    /**
     * @return list<SearchLimitRule> none when the option is not given
     */
    private function lookthroughRule(
        InputInterface $input,
        string $option,
        int $order,
        RuleSubject $subject,
    ): array {
        $lookthrough = $this->getCountOption(
            $input,
            $option,
        );

        if ($lookthrough === 0) {
            return [];
        }

        $rule = SearchLimitRule::for(
            $option,
            $order,
            new SearchLimits(maxSearchLookthrough: $lookthrough),
        );

        return [$rule->to($subject)];
    }
}
